"""Actions that free memory, and the logic behind the Boost tab."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess

import sysmon_core as core

GIB = 1024 ** 3

# Closing any of these would end the desktop session or the terminal in use.
PROTECTED = {
    "systemd", "gnome-shell", "gnome-session-binary", "gnome-session-service",
    "Xwayland", "Xorg", "gdm-session-worker", "dbus-daemon", "dbus-broker",
    "pipewire", "pipewire-pulse", "wireplumber", "ibus-daemon", "ptyxis",
    "ptyxis-agent", "ghostty", "gnome-terminal-server", "sshd",
}


def read_processes() -> list:
    """Own processes with PSS memory, so shared pages are not counted twice."""
    rows = []
    uid = os.getuid()
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        base = f"/proc/{entry.name}"
        try:
            if os.stat(base).st_uid != uid:
                continue
            exe = os.readlink(base + "/exe")
        except OSError:
            continue
        stat = core.read(base + "/stat")
        try:
            ppid = int(stat[stat.rfind(")") + 2:].split()[1])
        except (ValueError, IndexError):
            continue
        mem = 0
        for line in core.read(base + "/smaps_rollup").splitlines():
            if line.startswith(("Pss:", "SwapPss:")):
                mem += int(line.split()[1]) * 1024
        name = os.path.basename(exe.replace(" (deleted)", ""))
        rows.append({"pid": int(entry.name), "ppid": ppid, "uid": uid,
                     "name": name, "mem": mem})
    return rows


def group_apps(rows: list, me: int, uid: int) -> list:
    """Closable applications, biggest first."""
    by_pid = {r["pid"]: r for r in rows}
    blocked = set(PROTECTED)
    pid = me
    while pid in by_pid:
        blocked.add(by_pid[pid]["name"])
        pid = by_pid[pid]["ppid"]
    groups = {}
    for r in rows:
        if r["uid"] != uid or r["name"] in blocked:
            continue
        g = groups.setdefault(r["name"], {"name": r["name"], "mem": 0, "pids": []})
        g["mem"] += r["mem"]
        g["pids"].append(r["pid"])
    for g in groups.values():
        g["pids"].sort()
    return sorted(groups.values(), key=lambda g: g["mem"], reverse=True)


def app_groups() -> list:
    return group_apps(read_processes(), os.getpid(), os.getuid())


def close_app(name: str, sig: int = signal.SIGTERM) -> int:
    """Signal every process of one app. Re-reads /proc so PIDs are current."""
    sent = 0
    for group in app_groups():
        if group["name"] != name:
            continue
        for pid in group["pids"]:
            try:
                os.kill(pid, sig)
                sent += 1
            except OSError:
                pass
    return sent


def can_flush_swap(available: int, swap_used: int) -> bool:
    return swap_used > 0 and available > swap_used + GIB


ZRAM_CMD = (
    "apt-get install -y systemd-zram-generator && "
    "printf '[zram0]\\nzram-size = ram / 2\\ncompression-algorithm = zstd\\nswap-priority = 100\\n' "
    "> /etc/systemd/zram-generator.conf && "
    "systemctl daemon-reload && systemctl restart systemd-zram-setup@zram0.service && swapon --show"
)

# (id, label, root shell command, what it really does)
ACTIONS = [
    ("flush", "Move swap back into RAM", "swapoff -a && swapon -a",
     "Makes swapped apps responsive again. Only runs if RAM has room for it."),
    ("zram", "Install compressed swap (zram)", ZRAM_CMD,
     "Lasting fix for low memory. Downloads one package."),
    ("swappiness", "Prefer RAM over swap (swappiness 10)",
     "echo vm.swappiness=10 > /etc/sysctl.d/99-sysmon.conf && sysctl vm.swappiness=10",
     "Persists across reboots."),
    ("caches", "Drop file caches", "sync && echo 3 > /proc/sys/vm/drop_caches",
     "Rarely helps: Linux already releases cache when apps need RAM."),
]

PROFILES = ["power-saver", "balanced", "performance"]


def cycle_power_profile() -> str:
    """Switch to the next power profile. Returns its name, or '' on failure."""
    if not shutil.which("powerprofilesctl"):
        return ""
    current = core.run(["powerprofilesctl", "get"], timeout=3).strip()
    available = core.run(["powerprofilesctl", "list"], timeout=3)
    names = [p for p in PROFILES if p + ":" in available]
    if current not in names:
        return ""
    nxt = names[(names.index(current) + 1) % len(names)]
    ok = subprocess.run(["powerprofilesctl", "set", nxt], capture_output=True).returncode == 0
    return nxt if ok else ""
