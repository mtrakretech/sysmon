"""Background guard: watches memory, temperature and disk, and notifies."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import threading
import time

import sysmon_boost as boost
import sysmon_core as core

INTERVAL = 5
SUSTAIN = 3       # readings in a row before acting (15 s)
CALM = 6          # cool readings before restoring the power mode (30 s)
COOLDOWN = 600    # seconds between repeats of one alert

CONFIG_FILE = os.path.join(core.HOME, ".config", "sysmon", "config.json")
STATE_FILE = os.path.join(core.HOME, ".local", "share", "sysmon", "guard-profile")
DEFAULTS = {"thr_mem": 90, "thr_swap": 80, "thr_temp": 85, "thr_disk": 90, "guard_cool": True}


class Guard:
    """Decides what to do from a stream of readings. No side effects."""

    def __init__(self, cooling: bool = False):
        self.count = {}
        self.last = {}
        self.cooling = cooling

    def _held(self, key, condition, need=SUSTAIN) -> bool:
        self.count[key] = self.count.get(key, 0) + 1 if condition else 0
        return self.count[key] >= need

    def _alert(self, key, held, now, events):
        if held and now - self.last.get(key, -COOLDOWN) >= COOLDOWN:
            self.last[key] = now
            events.append(key)

    def step(self, r: dict, cfg: dict, now: float) -> list:
        events = []
        temp = r["temp"]
        hot = self._held("hot", temp is not None and temp >= cfg["thr_temp"])
        calm = self._held("calm", temp is not None and temp <= cfg["thr_temp"] - 15, CALM)
        if hot and cfg["guard_cool"] and not self.cooling:
            self.cooling = True
            events.append("cool")
        elif self.cooling and (calm or not cfg["guard_cool"]):
            self.cooling = False
            events.append("restore")
        self._alert("temp", hot, now, events)
        # Full swap only matters once RAM is also getting tight.
        tight = r["mem"] >= cfg["thr_mem"] or (r["swap"] >= cfg["thr_swap"] and r["mem"] >= 75)
        self._alert("mem", self._held("mem", tight), now, events)
        self._alert("disk", self._held("disk", r["disk"] >= cfg["thr_disk"]), now, events)
        return events


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        cfg.update({k: data[k] for k in DEFAULTS if k in data})
    except (OSError, ValueError):
        pass
    return cfg


def take_reading() -> dict:
    mem = core.meminfo()
    total = mem.get("MemTotal", 0)
    swap = mem.get("SwapTotal", 0)
    disk = shutil.disk_usage("/")
    return {
        "mem": core.percent(total - mem.get("MemAvailable", total), total),
        "swap": core.percent(swap - mem.get("SwapFree", swap), swap),
        "temp": core.read_temps().get("cpu"),
        "disk": core.percent(disk.used, disk.used + disk.free),
    }


def notify(title: str, body: str, urgency: str = "normal"):
    subprocess.run(["notify-send", "-a", "sysmon", "-u", urgency, "-i",
                    "utilities-system-monitor", title, body], check=False)


def offer_close(body: str, name: str):
    """Notification with a button. The app is closed only if it is clicked."""
    def work():
        out = subprocess.run(
            ["notify-send", "-a", "sysmon", "-u", "critical", "-A", f"close=Close {name}",
             "Memory is running low", body], capture_output=True, text=True, check=False)
        if out.stdout.strip() == "close":
            sent = boost.close_app(name)
            notify("sysmon", f"Asked {name} to quit ({sent} processes).")
    threading.Thread(target=work, daemon=True).start()


def set_profile(name: str) -> bool:
    return subprocess.run(["powerprofilesctl", "set", name],
                          capture_output=True, check=False).returncode == 0


def start_cooling():
    previous = core.run(["powerprofilesctl", "get"], timeout=3).strip()
    if previous and previous != "power-saver" and set_profile("power-saver"):
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        with open(STATE_FILE, "w", encoding="utf-8") as fh:
            fh.write(previous)
        notify("Cooling down", "CPU is hot: switched to power-saver until it cools.")


def stop_cooling():
    previous = core.read(STATE_FILE).strip()
    if not previous:
        return
    # Leave it alone if the user picked another mode in the meantime.
    if core.run(["powerprofilesctl", "get"], timeout=3).strip() == "power-saver":
        set_profile(previous)
    os.remove(STATE_FILE)


def act(event: str, r: dict):
    if event == "cool":
        start_cooling()
    elif event == "restore":
        stop_cooling()
    elif event == "temp":
        notify("High CPU temperature", f"{r['temp']:.0f} °C. Check airflow and heavy apps.", "critical")
    elif event == "disk":
        notify("Disk almost full", f"{r['disk']:.0f}% used. Open sysmon → Cleanup.")
    elif event == "mem":
        body = f"RAM {r['mem']:.0f}% used, swap {r['swap']:.0f}%."
        apps = boost.app_groups()
        if apps:
            top = apps[0]
            offer_close(f"{body} Biggest app: {top['name']} ({core.human(top['mem'])}). "
                        "Save your work before closing it.", top["name"])
        else:
            notify("Memory is running low", body, "critical")


def main() -> int:
    def quit_(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, quit_)
    stop_cooling()  # undo a cooling left over from a crash or power cut
    guard = Guard()
    try:
        while True:
            reading = take_reading()
            for event in guard.step(reading, load_config(), time.monotonic()):
                act(event, reading)
            time.sleep(INTERVAL)
    except KeyboardInterrupt:
        return 0
    finally:
        stop_cooling()
