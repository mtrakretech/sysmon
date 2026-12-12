#!/usr/bin/env python3
"""sysmon — full-featured system monitor & cleaner TUI.

Pure standard library (curses). Run:  sysmon
"""
from __future__ import annotations

import argparse
import curses
import json
import locale
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sysmon_core as core  # noqa: E402
import sysmon_boost as boost  # noqa: E402

VERSION = "1.1.0"
HOME = core.HOME
CONFIG_DIR = os.path.join(HOME, ".config", "sysmon")
STATE_DIR = os.path.join(HOME, ".local", "share", "sysmon")
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
HISTORY_FILE = os.path.join(STATE_DIR, "history.csv")

DEFAULTS = {
    "interval": 1.0,
    "thr_cpu": 90,
    "thr_mem": 90,
    "thr_swap": 80,
    "thr_disk": 90,
    "thr_temp": 85,
    "history": True,
    "history_interval": 60,
    "color": True,
    "guard_cool": True,
}

TABS = [
    "Dashboard", "Processes", "Disks", "Cleanup",
    "Logs", "Services", "Health", "Settings", "Boost",
]


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------

def load_config() -> dict:
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        for key in DEFAULTS:
            if key in data:
                cfg[key] = data[key]
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: dict) -> None:
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# background tasks
# ---------------------------------------------------------------------------

class Tasks:
    def __init__(self):
        self.q = queue.Queue()
        self.results = {}
        self.errors = {}
        self.active = set()
        self.lock = threading.Lock()

    def submit(self, key: str, fn) -> bool:
        with self.lock:
            if key in self.active:
                return False
            self.active.add(key)
        threading.Thread(target=self._worker, args=(key, fn), daemon=True).start()
        return True

    def _worker(self, key, fn):
        try:
            result = fn()
        except Exception as exc:  # noqa: BLE001
            result = exc
        self.q.put((key, result))

    def poll(self) -> bool:
        changed = False
        while True:
            try:
                key, result = self.q.get_nowait()
            except queue.Empty:
                break
            with self.lock:
                self.active.discard(key)
            if isinstance(result, Exception):
                self.errors[key] = str(result)
            else:
                self.results[key] = result
                self.errors.pop(key, None)
            changed = True
        return changed


# ---------------------------------------------------------------------------
# app
# ---------------------------------------------------------------------------

class App:
    def __init__(self, scr, cli_interval=None, no_history=False):
        self.scr = scr
        self.cfg = load_config()
        if cli_interval:
            self.cfg["interval"] = cli_interval
        self.no_history = no_history
        self.running = True
        self.paused = False
        self.tab = 0
        self.h = 0
        self.w = 0
        self.sample = None
        self.procs = []
        self.sampler = core.Sampler()
        self.tasks = Tasks()
        self.mono = False
        self.status = ""
        self.status_level = "info"
        self.status_time = 0.0
        self.last_refresh = 0.0
        self.last_history = 0.0
        self.hist_cpu = deque(maxlen=120)
        self.hist_mem = deque(maxlen=120)
        self.hist_swap = deque(maxlen=120)
        self.hist_net = deque(maxlen=120)
        self.tab_spans = []
        self.freeze_alerted = False

        # processes tab
        self.proc_sel = 0
        self.proc_off = 0
        self.proc_sort = "cpu"
        self.proc_rev = True
        self.proc_filter = ""

        # disks tab
        self.disk_scan = None
        self.disk_off = 0

        # cleanup tab
        self.clean_sel = 0
        self.clean_off = 0
        self.clean_checked = set()
        self.clean_cats = None
        self.clean_note = ""

        # logs
        self.log_lines = []
        self.log_off = 1 << 30
        self.log_filter = "all"
        self.log_search = ""

        # services
        self.svc_lines = []
        self.svc_off = 0
        self.svc_sel = 0
        self.svc_filter = ""

        # boost
        self.apps = []
        self.boost_sel = 0
        self.boost_off = 0

        # health
        self.health_off = 0
        self.freezes = []

        # settings
        self.set_sel = 0
        self.settings = [
            ("Refresh interval (s)", "interval", "float", 0.5, 10.0, 0.5, "{:.1f}"),
            ("CPU alert %", "thr_cpu", "int", 50, 100, 5, "{:.0f}"),
            ("RAM alert %", "thr_mem", "int", 50, 100, 5, "{:.0f}"),
            ("Swap alert %", "thr_swap", "int", 30, 100, 5, "{:.0f}"),
            ("Disk alert %", "thr_disk", "int", 50, 100, 5, "{:.0f}"),
            ("Temp alert °C", "thr_temp", "int", 50, 100, 5, "{:.0f}"),
            ("History logging", "history", "bool", 0, 1, 1, "{}"),
            ("History every (s)", "history_interval", "int", 10, 600, 10, "{:.0f}"),
            ("Colour mode", "color", "bool", 0, 1, 1, "{}"),
            ("Guard auto-cooling", "guard_cool", "bool", 0, 1, 1, "{}"),
        ]

        self._setup_screen()
        self.tasks.submit("cleanup", core.cleanup_categories)
        self.tasks.submit("journal", lambda: core.load_journal(800))
        self.tasks.submit("services", core.load_services)
        self.tasks.submit("freezes", core.scan_freezes)
        self.prime()

    def prime(self):
        """Take two samples ~250 ms apart so the first draw has valid rates."""
        try:
            self.sampler.collect()
            time.sleep(0.25)
            sample = self.sampler.collect()
        except Exception:  # noqa: BLE001
            return
        self.sample = sample
        self.procs = sample["procs"]
        self.hist_cpu.append(sample["cpu"])
        self.hist_mem.append(core.percent(sample["mem"]["used"], sample["mem"]["total"]))
        self.hist_swap.append(sample["swap"]["pct"])
        self.hist_net.append(min(100.0, (sample["net"]["rx"] + sample["net"]["tx"]) / 1024 / 1024))

    # -- curses setup -------------------------------------------------------

    def _setup_screen(self):
        curses.curs_set(0)
        try:
            curses.set_escdelay(25)
        except AttributeError:
            pass
        self.scr.nodelay(False)
        self.scr.timeout(100)
        self.scr.keypad(True)
        try:
            curses.start_color()
            curses.use_default_colors()
            if curses.COLORS >= 256:
                pairs = {
                    1: (81, -1), 2: (114, -1), 3: (221, -1), 4: (203, -1),
                    5: (147, -1), 6: (111, -1), 7: (250, -1),
                }
            else:
                pairs = {
                    1: (curses.COLOR_CYAN, -1), 2: (curses.COLOR_GREEN, -1),
                    3: (curses.COLOR_YELLOW, -1), 4: (curses.COLOR_RED, -1),
                    5: (curses.COLOR_MAGENTA, -1), 6: (curses.COLOR_BLUE, -1),
                    7: (curses.COLOR_WHITE, -1),
                }
            for idx, (fg, bg) in pairs.items():
                curses.init_pair(idx, fg, bg)
            self.mono = not self.cfg.get("color", True)
        except curses.error:
            self.mono = True
        try:
            curses.mousemask(curses.ALL_MOUSE_EVENTS)
        except curses.error:
            pass
        try:
            self.scr.bkgdset(" ")
        except curses.error:
            pass

    # -- drawing helpers ----------------------------------------------------

    def c(self, name, bold=False, dim=False):
        if self.mono:
            attr = 0
            if bold:
                attr |= curses.A_BOLD
            if dim:
                attr |= curses.A_DIM
            return attr
        code = {"title": 1, "ok": 2, "warn": 3, "crit": 4,
                "info": 5, "acc": 6, "dim": 7}.get(name, 7)
        attr = curses.color_pair(code)
        if bold:
            attr |= curses.A_BOLD
        if dim:
            attr |= curses.A_DIM
        return attr

    def put(self, y, x, text, attr=0, width=None):
        if self.h <= 0 or self.w <= 0:
            return
        if y < 0 or y >= self.h or x < 0 or x >= self.w:
            return
        if width is None:
            width = self.w - x
        width = max(0, min(width, self.w - x))
        if width <= 0 or not text:
            return
        try:
            self.scr.addnstr(y, x, str(text), width, attr)
        except curses.error:
            pass

    def hline(self, y, x, width, attr=None, char="─"):
        if attr is None:
            attr = self.c("dim")
        self.put(y, x, char * max(0, width), attr)

    def box(self, y, x, h, w, title="", color=None):
        if h < 3 or w < 6:
            return
        if y + h > self.h or x + w > self.w:
            return
        attr = color if color is not None else self.c("dim")
        blank = " " * max(0, w - 2)
        for i in range(1, h - 1):
            self.put(y + i, x + 1, blank, 0)
        self.put(y, x, "┌" + "─" * (w - 2) + "┐", attr)
        for i in range(1, h - 1):
            self.put(y + i, x, "│", attr)
            self.put(y + i, x + w - 1, "│", attr)
        self.put(y + h - 1, x, "└" + "─" * (w - 2) + "┘", attr)
        if title:
            self.put(y, x + 2, f" {title} ", self.c("title", bold=True))

    def bar(self, pct, width, warn=70, crit=90):
        pct = max(0.0, min(100.0, float(pct or 0)))
        width = max(1, int(width))
        filled = int(round(pct / 100.0 * width))
        if pct >= crit:
            attr = self.c("crit")
        elif pct >= warn:
            attr = self.c("warn")
        else:
            attr = self.c("ok")
        return "█" * filled + "░" * (width - filled), attr

    def spark(self, values, width, maxval=100.0):
        chars = "▁▂▃▄▅▆▇█"
        if not values or width <= 0:
            return " " * max(0, width)
        vals = list(values)[-width:]
        out = []
        for val in vals:
            idx = int(max(0.0, min(1.0, float(val) / maxval)) * (len(chars) - 1))
            out.append(chars[idx])
        text = "".join(out)
        return text.rjust(width)

    def set_status(self, msg, level="info"):
        self.status = msg
        self.status_level = level
        self.status_time = time.time()

    # -- data ---------------------------------------------------------------

    def refresh_data(self):
        self.sample = self.sampler.collect()
        self.procs = self.sample["procs"]
        s = self.sample
        self.hist_cpu.append(s["cpu"])
        self.hist_mem.append(core.percent(s["mem"]["used"], s["mem"]["total"]))
        self.hist_swap.append(s["swap"]["pct"])
        self.hist_net.append(min(100.0, (s["net"]["rx"] + s["net"]["tx"]) / 1024 / 1024))
        self.write_history()

    def write_history(self):
        if self.no_history or not self.cfg.get("history"):
            return
        now = time.time()
        if now - self.last_history < float(self.cfg.get("history_interval", 60)):
            return
        self.last_history = now
        if not self.sample:
            return
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            new = not os.path.exists(HISTORY_FILE)
            s = self.sample
            with open(HISTORY_FILE, "a", encoding="utf-8") as fh:
                if new:
                    fh.write("timestamp,cpu_pct,mem_pct,swap_pct,disk_pct,gpu_util,cpu_temp\n")
                disk = next((d for d in s["disks"] if d["mount"] == "/"), None)
                temp = s.get("temps", {}).get("cpu") or 0
                gpu = s.get("gpu", {})
                fh.write(
                    f"{core.utcstamp()},{s['cpu']:.1f},"
                    f"{core.percent(s['mem']['used'], s['mem']['total']):.1f},"
                    f"{s['swap']['pct']:.1f},"
                    f"{disk['pct'] if disk else 0:.1f},"
                    f"{(gpu.get('util') or 0) if gpu.get('ok') else 0:.0f},"
                    f"{temp:.1f}\n"
                )
        except OSError:
            pass

    def reload_all(self):
        self.tasks.submit("cleanup", core.cleanup_categories)
        self.tasks.submit("journal", lambda: core.load_journal(800))
        self.tasks.submit("services", core.load_services)
        self.tasks.submit("freezes", core.scan_freezes)

    # -- alerts -------------------------------------------------------------

    def alerts(self):
        out = []
        s = self.sample
        if not s:
            return out
        if s["cpu"] >= self.cfg["thr_cpu"]:
            out.append(f"CPU {s['cpu']:.0f}%")
        mem_pct = core.percent(s["mem"]["used"], s["mem"]["total"])
        if mem_pct >= self.cfg["thr_mem"]:
            out.append(f"RAM {mem_pct:.0f}%")
        if s["swap"]["total"] and s["swap"]["pct"] >= self.cfg["thr_swap"]:
            out.append(f"SWAP {s['swap']['pct']:.0f}%")
        disk = next((d for d in s["disks"] if d["mount"] == "/"), None)
        if disk and disk["pct"] >= self.cfg["thr_disk"]:
            out.append(f"DISK {disk['pct']:.0f}%")
        temp = s.get("temps", {}).get("cpu")
        if temp is not None and temp >= self.cfg["thr_temp"]:
            out.append(f"CPU {temp:.0f}°C")
        return out

    # -- main loop ----------------------------------------------------------

    def run(self):
        last = time.time()
        need = True
        while self.running:
            now = time.time()
            if not self.paused and now - last >= float(self.cfg["interval"]):
                try:
                    self.refresh_data()
                except Exception as exc:  # noqa: BLE001
                    self.set_status(f"refresh error: {exc}", "crit")
                last = now
                need = True
            if self.tasks.poll():
                self.sync_tasks()
                need = True
            if need:
                self.draw()
                need = False
            try:
                ch = self.scr.getch()
            except curses.error:
                ch = -1
            if ch != -1:
                self.handle(ch)
                need = True

    def sync_tasks(self):
        r = self.tasks.results
        if "cleanup" in r:
            self.clean_cats = r["cleanup"]
            self.clean_sel = min(self.clean_sel, max(0, len(self.clean_cats) - 1))
        if "journal" in r:
            self.log_lines = r["journal"]
        if "services" in r:
            self.svc_lines = r["services"]
        if "freezes" in r:
            self.freezes = r["freezes"]
            bad = [f for f in self.freezes if f.get("clean") is False]
            if bad and not self.freeze_alerted:
                self.freeze_alerted = True
                self.set_status(f"{len(bad)} unclean shutdown (freeze/crash) detected — see Health", "warn")
        if "apps" in r:
            self.apps = r["apps"]
        if "diskscan" in r:
            self.disk_scan = r.pop("diskscan")
            self.disk_off = 0
            self.set_status(
                f"Disk scan complete — {len(self.disk_scan.get('dirs', []))} dirs, "
                f"{len(self.disk_scan.get('files', []))} files", "ok")
        if "clean" in r:
            deleted, errors, label = r.pop("clean")
            if errors:
                self.set_status(f"Cleaned {deleted} path(s), {len(errors)} error(s)", "warn")
            else:
                self.set_status(f"Cleaned {deleted} path(s) — {label}", "ok")
            self.tasks.submit("cleanup", core.cleanup_categories)

    # -- draw ---------------------------------------------------------------

    def draw(self):
        try:
            self.h, self.w = self.scr.getmaxyx()
            self.scr.erase()
            self.draw_header()
            if self.h < 24 or self.w < 80:
                self.put(self.h // 2, 2, "Terminal too small — resize to at least 80x24", self.c("crit"))
                self.scr.refresh()
                return
            self.draw_tabs()
            {
                0: self.draw_dashboard,
                1: self.draw_processes,
                2: self.draw_disks,
                3: self.draw_cleanup,
                4: self.draw_logs,
                5: self.draw_services,
                6: self.draw_health,
                7: self.draw_settings,
                8: self.draw_boost,
            }[self.tab]()
            self.draw_footer()
            self.scr.refresh()
        except curses.error:
            pass

    def draw_header(self):
        s = self.sample
        title = f" SYSMON v{VERSION} "
        self.put(0, 0, title, self.c("acc", bold=True))
        right = time.strftime("%H:%M:%S")
        if s:
            if self.w < 104:
                right = f"up {core.fmt_uptime(s['uptime'])} · {s['load'][0]:.2f} · {right}"
            else:
                right = f"{core.fmt_uptime(s['uptime'])}  ·  load {s['load'][0]:.2f}  ·  {right}"
        if self.paused:
            right = "PAUSED  ·  " + right
        rx = max(0, self.w - len(right) - 2)
        self.put(0, rx, right, self.c("warn" if self.paused else "info"))
        x = len(title) + 1
        if s:
            parts = [s["host"], s["kernel"], f"{s['nproc']} threads"]
            avail = rx - x - 2
            info = ""
            for count in (3, 2, 1):
                candidate = "  ·  ".join(parts[:count])
                if len(candidate) <= avail:
                    info = candidate
                    break
            if info and avail > 8:
                self.put(0, x, info, self.c("dim"))
        self.hline(1, 0, self.w, self.c("dim"))

    def draw_tabs(self):
        short = ["Dash", "Proc", "Disk", "Clean", "Logs", "Svc", "Health", "Set", "Boost"]
        names = TABS if self.w >= 116 else short
        x = 1
        self.tab_spans = []
        for i, name in enumerate(names):
            label = f" {i + 1} {name} " if self.w >= 90 else f"{i + 1} {name}"
            if i == self.tab:
                attr = self.c("acc", bold=True)
                self.put(2, x, label, curses.A_REVERSE | attr)
            else:
                self.put(2, x, label, self.c("dim"))
            self.tab_spans.append((x, x + len(label), i))
            x += len(label) + 1

    def draw_footer(self):
        keys = {
            0: "Tab next · 1-9 jump · 9 free RAM · w power mode · r refresh · +/- interval · p pause · e export · ? help · q quit",
            1: "↑↓ · s sort · / filter · i info · k TERM · K KILL · z pause · c resume · n/N priority · ? help",
            2: "s scan dirs/files · r rescan · ↑↓ scroll · e export · ? help",
            3: "space check · a safe · n none · c clean · f free all safe · s rescan · i info · ? help",
            4: "↑↓ scroll · f filter · / search · r reload · G end · e export · ? help",
            5: "↑↓ select · / filter · u start · x stop · t restart · r reload · ? help",
            6: "↑↓ scroll · s rescan freezes · r refresh · e export · ? help",
            7: "↑↓ field · ←→ adjust · enter edit · s save · ? help · q quit",
            8: "↑↓ select · enter run / close app · r rescan · w power mode · ? help",
        }[self.tab]
        self.put(self.h - 2, 1, keys, self.c("dim"))

        # status / alerts, reserving the right edge for the task spinner
        alert = self.alerts()
        now = time.time()
        if self.status and now - self.status_time < 8:
            level = {"ok": "ok", "warn": "warn", "crit": "crit"}.get(self.status_level, "info")
            text = self.status
            attr = self.c(level, bold=True)
        elif alert:
            text = "ALERT: " + " · ".join(alert)
            attr = self.c("crit", bold=True)
        else:
            text = ""
            attr = 0
        spin = "|/-\\"[int(time.time() * 4) % 4]
        label = ",".join(sorted(self.tasks.active))
        reserve = len(label) + 4 if label else 0
        if text:
            self.put(self.h - 1, 1, text[: max(0, self.w - 2 - reserve)], attr)

        if label:
            self.put(self.h - 1, max(0, self.w - len(label) - 4), f"{spin} {label}", self.c("info"))

    # -- dashboard ----------------------------------------------------------

    def draw_dashboard(self):
        s = self.sample
        if not s:
            self.put(6, 2, "Collecting initial sample…", self.c("info"))
            return
        top = 4
        avail = self.h - 6
        proc_h = 7 if avail >= 26 else 4
        left_h = avail - proc_h
        lw = max(40, int(self.w * 0.56))
        rw = self.w - lw
        cpu_h = min(11, max(5, int(left_h * 0.42)))
        mem_h = 6
        net_h = left_h - cpu_h - mem_h
        if net_h < 3:
            cpu_h = max(5, left_h - 8)
            net_h = left_h - cpu_h - mem_h
        y = top
        self.draw_cpu_box(y, 0, cpu_h, lw, s)
        y += cpu_h
        self.draw_mem_box(y, 0, mem_h, lw, s)
        y += mem_h
        if net_h > 0:
            self.draw_net_box(y, 0, net_h, lw, s)
        ry = top
        sys_h = 7 if left_h >= 22 else 5
        self.draw_sys_box(ry, lw, sys_h, rw, s)
        ry += sys_h
        temp_h = 8 if left_h >= 24 else 6
        self.draw_temp_box(ry, lw, temp_h, rw, s)
        ry += temp_h
        disk_h = top + left_h - ry
        if disk_h >= 3:
            self.draw_disk_box(ry, lw, disk_h, rw, s)
        self.draw_proc_box(top + left_h, 0, proc_h, self.w, s)

    def draw_cpu_box(self, y, x, h, w, s):
        self.box(y, x, h, w, f"CPU  {s['cores'] and len(s['cores']) or 0} cores")
        iy, ix, iw = y + 1, x + 2, w - 4
        if iw < 20:
            return
        self.put(iy, ix, f"TOTAL {s['cpu']:5.1f}%", self.c("title", bold=True))
        barw = max(8, iw - 34)
        text, attr = self.bar(s["cpu"], barw)
        self.put(iy, ix + 14, text, attr)
        self.put(iy, ix + 15 + barw, self.spark(self.hist_cpu, min(16, iw - barw - 16)), self.c("info"))

        rows = max(0, h - 3)
        colw = max(12, iw // 2)
        for i, val in enumerate(s["cores"][: rows * 2]):
            cx = ix + (i % 2) * colw
            cy = iy + 1 + (i // 2)
            self.put(cy, cx, f"C{i:<2d} {val:5.1f}%", self.c("dim"))
            btxt, battr = self.bar(val, max(4, colw - 15))
            self.put(cy, cx + 10, btxt, battr)

    def draw_mem_box(self, y, x, h, w, s):
        self.box(y, x, h, w, "MEMORY")
        iy, ix, iw = y + 1, x + 2, w - 4
        if h < 4 or iw < 24:
            return
        mem = s["mem"]
        mpct = core.percent(mem["used"], mem["total"])

        def usage_row(yy, label, pctval, warn, crit):
            self.put(yy, ix, label, self.c("title"))
            avail = iw - len(label) - 1 - 5
            if avail < 4:
                return
            barw = min(30, avail)
            btxt, battr = self.bar(pctval, barw, warn, crit)
            self.put(yy, ix + len(label) + 1, btxt, battr)
            self.put(yy, ix + len(label) + 1 + barw, f" {pctval:3.0f}%", battr)

        usage_row(iy, f"RAM  {core.human(mem['used'])} / {core.human(mem['total'])}",
                  mpct, 70, 90)
        sw = s["swap"]
        if sw["total"]:
            usage_row(iy + 1, f"SWAP {core.human(sw['used'])} / {core.human(sw['total'])}",
                      sw["pct"], 50, 80)
        else:
            self.put(iy + 1, ix, "SWAP no swap configured", self.c("warn"))
        psi = s["psi"]["memory"].get("full", {}).get("avg10", 0)
        if h >= 6:
            io = s["psi"]["io"].get("full", {}).get("avg10", 0)
            self.put(iy + 2, ix,
                     f"PSI mem {psi:4.1f}%  io {io:4.1f}%   cache {core.human(mem['cached'])}",
                     self.c("dim"), width=iw)

    def draw_net_box(self, y, x, h, w, s):
        self.box(y, x, h, w, "NETWORK / I/O")
        iy, ix, iw = y + 1, x + 2, w - 4
        self.put(iy, ix, f"NET  ↓ {core.human_speed(s['net']['rx']):>12}   ↑ {core.human_speed(s['net']['tx']):>12}",
                 self.c("info"))
        if h >= 5:
            self.put(iy + 1, ix,
                     f"DISK R {core.human_speed(s['diskio']['read']):>12}   W {core.human_speed(s['diskio']['write']):>12}",
                     self.c("info"))
        if h >= 6:
            self.put(iy + 2, ix,
                     f"LOAD {s['load'][0]:.2f} {s['load'][1]:.2f} {s['load'][2]:.2f}   "
                     f"PROCS {len(self.procs)}", self.c("dim"))
        if h >= 7:
            top = max(self.procs, key=lambda p: p["rss"], default=None)
            if top:
                self.put(iy + 3, ix,
                         f"TOP MEM {top['comm'][:18]:<18} {core.human(top['rss'])}",
                         self.c("dim"))

    def draw_sys_box(self, y, x, h, w, s):
        self.box(y, x, h, w, "SYSTEM")
        iy, ix = y + 1, x + 2
        self.put(iy, ix, f"{s['host']}", self.c("title", bold=True))
        self.put(iy + 1, ix, f"Kernel  {s['kernel']}", self.c("dim"))
        self.put(iy + 2, ix, f"Uptime  {core.fmt_uptime(s['uptime'])}", self.c("dim"))
        if h >= 6:
            self.put(iy + 3, ix,
                     f"Load    {s['load'][0]:.2f} {s['load'][1]:.2f} {s['load'][2]:.2f}",
                     self.c("dim"))
            line = f"Procs   {len(self.procs)}"
            fr = s.get("freq") or {}
            if fr.get("avg"):
                gov = (fr.get("governor") or "")[:10]
                line += f" · {fr['avg'] / 1000.0:.1f} GHz {gov}"
            self.put(iy + 4, ix, line, self.c("dim"), width=w - 4)

    def draw_temp_box(self, y, x, h, w, s):
        self.box(y, x, h, w, "TEMPERATURES / GPU")
        iy, ix = y + 1, x + 2
        t = s.get("temps", {})
        gpu = s.get("gpu", {})
        rows = []
        if t.get("cpu") is not None:
            rows.append(("CPU package", f"{t['cpu']:.0f} °C", self._temp_attr(t["cpu"])))
        if t.get("core_max") is not None:
            rows.append(("CPU max core", f"{t['core_max']:.0f} °C", self._temp_attr(t["core_max"])))
        if t.get("nvme") is not None:
            rows.append(("NVMe", f"{t['nvme']:.0f} °C", self._temp_attr(t["nvme"], 80, 90)))
        if gpu.get("ok"):
            rows.append(("GPU", f"{gpu.get('temp') or 0:.0f} °C · {gpu.get('util') or 0:.0f}% util", self.c("info")))
            rows.append(("VRAM", f"{core.human(gpu.get('mem_used', 0))} / {core.human(gpu.get('mem_total', 0))}", self.c("dim")))
            rows.append(("Power", f"{gpu.get('power') or 0:.0f} W" +
                          (f" / {gpu['power_limit']:.0f} W" if gpu.get("power_limit") else ""), self.c("dim")))
            if gpu.get("fan") is not None:
                rows.append(("Fan", f"{gpu['fan']:.0f}%", self.c("dim")))
        else:
            rows.append(("GPU", "nvidia-smi unavailable", self.c("dim")))
        for i, (label, val, attr) in enumerate(rows[: max(0, h - 2)]):
            self.put(iy + i, ix, f"{label:<14}{val}", attr)

    def _temp_attr(self, val, warn=75, crit=85):
        if val >= crit:
            return self.c("crit", bold=True)
        if val >= warn:
            return self.c("warn")
        return self.c("ok")

    def draw_disk_box(self, y, x, h, w, s):
        self.box(y, x, h, w, "DISKS")
        iy, ix, iw = y + 1, x + 2, w - 4
        for i, d in enumerate(s["disks"][: max(0, h - 2)]):
            label = d["mount"]
            if d["mount"] == "/":
                label = "/ (root)"
            pct = d["pct"]
            free = core.human(d["free"])
            self.put(iy + i, ix, f"{label[:12]:<12}", self.c("title" if d["mount"] == "/" else "dim"))
            barw = max(4, min(20, iw - 26))
            if iw - 13 - barw - 1 < 6:
                barw = max(3, iw - 13 - 7)
            btxt, battr = self.bar(pct, barw, warn=80, crit=90)
            self.put(iy + i, ix + 13, btxt, battr)
            tail = f"{pct:3.0f}%"
            if iw - 13 - barw - 1 >= len(tail) + 1 + len(free):
                tail += f" {free}"
            self.put(iy + i, ix + 14 + barw, tail,
                     battr if pct >= 80 else self.c("dim"))

    def draw_proc_box(self, y, x, h, w, s):
        self.box(y, x, h, w, "TOP PROCESSES (by CPU)")
        iy, ix = y + 1, x + 2
        if h < 4:
            return
        header = f"{'PID':>7} {'USER':<10} {'CPU%':>6} {'MEM%':>6} {'RSS':>9}  COMMAND"
        self.put(iy, ix, header, self.c("title", bold=True))
        rows = max(0, h - 3)
        for i, p in enumerate(self.procs[:rows]):
            line = (f"{p['pid']:>7} {p['user'][:10]:<10} {p['cpu']:>6.1f} {p['mem']:>6.1f} "
                    f"{core.human(p['rss']):>9}  {p['cmd'][: max(0, w - 50)]}")
            attr = self.c("crit") if p["cpu"] > 80 else 0
            self.put(iy + 1 + i, ix, line, attr)

    # -- processes ----------------------------------------------------------

    def proc_view(self):
        procs = self.procs
        if self.proc_filter:
            needle = self.proc_filter.lower()
            procs = [p for p in procs if needle in p["cmd"].lower()
                     or needle in p["user"].lower() or needle in p["comm"].lower()]
        key = {"cpu": "cpu", "mem": "mem", "pid": "pid", "name": "comm"}[self.proc_sort]
        return sorted(procs, key=lambda p: p[key], reverse=self.proc_rev)

    def draw_processes(self):
        procs = self.proc_view()
        self.proc_sel = max(0, min(self.proc_sel, len(procs) - 1))
        rows = self.h - 8
        if self.proc_sel < self.proc_off:
            self.proc_off = self.proc_sel
        if self.proc_sel >= self.proc_off + rows:
            self.proc_off = self.proc_sel - rows + 1
        flt = self.proc_filter or "none"
        order = "desc" if self.proc_rev else "asc"
        self.put(4, 1, f"Sort: {self.proc_sort} {order}   Filter: {flt}   "
                       f"Processes: {len(procs)}/{len(self.procs)}   "
                       f"[s] sort  [R] reverse  [/] filter", self.c("dim"))
        header = f"{'PID':>7} {'USER':<10} {'CPU%':>6} {'MEM%':>6} {'RSS':>9} {'S':<2}  COMMAND"
        self.put(5, 1, header, self.c("title", bold=True))
        for i in range(rows):
            idx = self.proc_off + i
            if idx >= len(procs):
                break
            p = procs[idx]
            line = (f"{p['pid']:>7} {p['user'][:10]:<10} {p['cpu']:>6.1f} {p['mem']:>6.1f} "
                    f"{core.human(p['rss']):>9} {p['state']:<2}  "
                    f"{p['cmd'][: max(0, self.w - 52)]}")
            attr = 0
            if p["cpu"] >= 50:
                attr = self.c("warn")
            if p["cpu"] >= 90:
                attr = self.c("crit")
            if idx == self.proc_sel:
                self.put(6 + i, 1, line.ljust(min(self.w - 2, len(line) + 4)),
                         curses.A_REVERSE | self.c("acc"))
            else:
                self.put(6 + i, 1, line, attr)

    def kill_selected(self, sig):
        procs = self.proc_view()
        if not procs:
            return
        p = procs[max(0, min(self.proc_sel, len(procs) - 1))]
        signame = "SIGTERM" if sig == 15 else "SIGKILL"
        if not self.confirm(f"Send {signame} to PID {p['pid']} ({p['comm']})?", "Kill process"):
            return
        try:
            os.kill(p["pid"], sig)
            self.set_status(f"Sent {signame} to {p['pid']}", "ok")
        except PermissionError:
            if self.confirm(f"Permission denied for PID {p['pid']} ({p['comm']}).\n\n"
                            f"Retry with sudo (asks password)?", "Root required"):
                self.run_interactive(f"sudo kill -{sig} {p['pid']}", f"kill {p['pid']}")
        except OSError as exc:
            self.set_status(f"kill failed: {exc}", "crit")

    # -- disks --------------------------------------------------------------

    def draw_disks(self):
        s = self.sample
        if not s:
            return
        y = 4
        h = min(len(s["disks"]) + 3, 9)
        self.box(y, 0, h, self.w, "FILESYSTEMS")
        iy = y + 1
        header = f"{'MOUNT':<18} {'FS':<8} {'USED':>9} {'TOTAL':>9} {'FREE':>9} {'USE%':>5}"
        self.put(iy, 2, header, self.c("title", bold=True))
        for i, d in enumerate(s["disks"][: max(0, h - 3)]):
            line = (f"{d['mount'][:18]:<18} {d['fstype']:<8} {core.human(d['used']):>9} "
                    f"{core.human(d['total']):>9} {core.human(d['free']):>9} {d['pct']:>4.0f}%")
            attr = self.c("crit") if d["pct"] >= 90 else (self.c("warn") if d["pct"] >= 80 else 0)
            self.put(iy + 1 + i, 2, line, attr)
        y += h + 1
        h2 = self.h - 3 - y
        self.box(y, 0, h2, self.w, "SCAN — [s] scan home for largest dirs & files")
        if not self.disk_scan:
            msg = "Press s to scan (may take a few seconds)…" if "diskscan" not in self.tasks.active else "Scanning…"
            self.put(y + 2, 3, msg, self.c("dim"))
            return
        iy = y + 1
        dirs = self.disk_scan.get("dirs", [])
        files = self.disk_scan.get("files", [])
        col = max(40, self.w // 2)
        self.put(iy, 2, "Largest directories", self.c("title", bold=True))
        self.put(iy, col + 2, "Largest files", self.c("title", bold=True))
        maxrows = max(0, h2 - 4)
        maxlen = max(len(dirs), len(files))
        self.disk_off = max(0, min(self.disk_off, max(0, maxlen - maxrows)))
        for i in range(maxrows):
            idx = self.disk_off + i
            if idx < len(dirs):
                size, path = dirs[idx]
                self.put(iy + 1 + i, 2,
                         f"{core.human(size):>9}  {path.replace(HOME, '~')[:col - 14]}",
                         self.c("dim"))
            if idx < len(files):
                size, path = files[idx]
                self.put(iy + 1 + i, col + 2,
                         f"{core.human(size):>9}  {path.replace(HOME, '~')[: self.w - col - 16]}",
                         self.c("dim"))
        if maxlen > maxrows:
            self.put(y + h2 - 2, 2,
                     f"↕ {self.disk_off + 1}–{min(maxlen, self.disk_off + maxrows)} of {maxlen}",
                     self.c("dim"))

    def scan_disks(self):
        def work():
            out = core.run(["du", "-xh", "--max-depth=1", HOME], timeout=120)
            dirs = []
            for line in out.splitlines():
                parts = line.split("\t", 1)
                if len(parts) != 2:
                    continue
                try:
                    size = _parse_du(parts[0])
                except ValueError:
                    continue
                dirs.append((size, parts[1]))
            dirs.sort(reverse=True)
            files = [(b["size"], b["path"]) for b in core.big_files(200, 25)]
            return {"dirs": dirs[:25], "files": files}
        if self.tasks.submit("diskscan", work):
            self.set_status("Scanning disk usage…", "info")

    # -- cleanup ------------------------------------------------------------

    def draw_cleanup(self):
        self.put(4, 1, "Cleanup candidates — select with space, then [c] to clean. "
                       "Root actions will ask for sudo.", self.c("dim"))
        if not self.clean_cats:
            msg = "Scanning…" if "cleanup" in self.tasks.active else "No scan data — press s"
            self.put(6, 2, msg, self.c("info"))
            return
        if self.clean_sel < self.clean_off:
            self.clean_off = self.clean_sel
        rows = self.h - 10
        if self.clean_sel >= self.clean_off + rows:
            self.clean_off = self.clean_sel - rows + 1
        header = f"{'':<3} {'CATEGORY':<40} {'SIZE':>10} {'RISK':<7} {'N':>3}"
        self.put(5, 1, header, self.c("title", bold=True))
        total_sel = 0
        for i in range(rows):
            idx = self.clean_off + i
            if idx >= len(self.clean_cats):
                break
            cat = self.clean_cats[idx]
            checked = cat["id"] in self.clean_checked
            if checked:
                total_sel += cat["size"]
            mark = "[x]" if checked else "[ ]"
            name = cat["name"][:40]
            risk = cat["risk"]
            attr = {"safe": self.c("ok"), "low": self.c("info"),
                    "medium": self.c("warn"), "high": self.c("crit")}.get(risk, 0)
            noauto = " *noauto" if cat.get("noauto") else ""
            line = f"{mark} {name:<40} {core.human(cat['size']):>10} {risk:<7} {cat.get('count', 0):>3}"
            if idx == self.clean_sel:
                self.put(6 + i, 1, line.ljust(self.w - 2), curses.A_REVERSE | self.c("acc"))
            else:
                self.put(6 + i, 1, line, attr)
        total_all = sum(c["size"] for c in self.clean_cats if not c.get("noauto"))
        self.put(self.h - 4, 1,
                 f"Selected: {core.human(total_sel)} in {len(self.clean_checked)} categories   ·   "
                 f"scan total: {core.human(total_all)}", self.c("info"))
        if self.clean_note:
            self.put(self.h - 3, 1, self.clean_note, self.c("dim"))

    def clean_action(self):
        if not self.clean_cats:
            return
        selected = [c for c in self.clean_cats if c["id"] in self.clean_checked]
        if not selected:
            self.set_status("Nothing selected — use space to check categories", "warn")
            return
        if any(c.get("noauto") for c in selected):
            self.set_status("Report-only category selected (files >500MB) — remove those manually", "warn")
            return
        total = sum(c["size"] for c in selected)
        if not self.confirm(f"Delete {len(selected)} categor{'y' if len(selected) == 1 else 'ies'} "
                            f"(~{core.human(total)})?\n\n" + "\n".join("• " + c["name"] for c in selected[:8]),
                            "Clean up"):
            return
        user_paths = []
        root_cmds = []
        for cat in selected:
            if cat.get("cmd"):
                root_cmds.append(cat)
            else:
                user_paths.extend(cat.get("paths", []))
        if user_paths:
            def work():
                before = shutil.disk_usage(HOME).free
                deleted, errors = core.delete_paths(user_paths)
                freed = max(0, shutil.disk_usage(HOME).free - before)
                return deleted, errors, f"freed {core.human(freed)}"
            if self.tasks.submit("clean", work):
                self.set_status("Cleaning user files…", "info")
        for cat in root_cmds:
            cmd = cat["cmd"]
            full = f"sudo bash -c {shlex.quote(cmd)}"
            self.run_interactive(full, f"root action: {cat['name']}")
        self.clean_checked.clear()
        if root_cmds and not user_paths:
            self.tasks.submit("cleanup", core.cleanup_categories)

    # -- logs ---------------------------------------------------------------

    def log_view(self):
        lines = core.filter_journal(self.log_lines, self.log_filter)
        if self.log_search:
            needle = self.log_search.lower()
            lines = [ln for ln in lines if needle in ln.lower()]
        return lines

    def log_bottom(self):
        rows = max(1, self.h - 7)
        return max(0, len(self.log_view()) - rows)

    def draw_logs(self):
        lines = self.log_view()
        self.put(4, 1, f"Filter: {self.log_filter:<9} Search: {self.log_search or '—'}   "
                       f"Lines: {len(lines)}   [f] cycle  [/] search  [r] reload", self.c("dim"))
        rows = self.h - 7
        bottom = max(0, len(lines) - rows)
        if self.log_off > (1 << 29):
            off = bottom
        else:
            self.log_off = min(self.log_off, bottom)
            off = self.log_off
        for i in range(rows):
            idx = off + i
            if idx >= len(lines):
                break
            line = lines[idx]
            low = line.lower()
            attr = self.c("dim")
            if any(k in low for k in ("error", "fail", "panic", "crit", "oom", "segfault",
                                      "crash", "died", "exception", "traceback")):
                attr = self.c("crit")
            elif any(k in low for k in ("warn", "denied", "timeout", "unexpectedly")):
                attr = self.c("warn")
            self.put(5 + i, 1, line[: self.w - 3], attr)

    def reload_logs(self):
        if self.tasks.submit("journal", lambda: core.load_journal(800)):
            self.log_off = 1 << 30
            self.set_status("Reloading journal…", "info")

    # -- services -----------------------------------------------------------

    def service_view(self):
        units = self.svc_lines
        if self.svc_filter:
            needle = self.svc_filter.lower()
            units = [u for u in units if needle in u["unit"].lower() or needle in u["desc"].lower()]
        return units

    def draw_services(self):
        units = self.service_view()
        self.svc_sel = max(0, min(self.svc_sel, len(units) - 1))
        rows = self.h - 8
        if self.svc_sel < self.svc_off:
            self.svc_off = self.svc_sel
        if self.svc_sel >= self.svc_off + rows:
            self.svc_off = self.svc_sel - rows + 1
        failed = sum(1 for u in units if u["active"] == "failed")
        self.put(4, 1, f"Services: {len(units)}   failed: {failed}   "
                       f"filter: {self.svc_filter or 'none'}   [u] start [x] stop [t] restart [r] reload",
                 self.c("dim"))
        self.put(5, 1, f"{'UNIT':<46} {'ACTIVE':<10} {'SUB':<10} DESCRIPTION", self.c("title", bold=True))
        for i in range(rows):
            idx = self.svc_off + i
            if idx >= len(units):
                break
            u = units[idx]
            line = f"{u['unit'][:46]:<46} {u['active'][:10]:<10} {u['sub'][:10]:<10} {u['desc'][: self.w - 70]}"
            if u["active"] == "failed":
                attr = self.c("crit")
            elif u["active"] == "active":
                attr = self.c("dim")
            else:
                attr = self.c("warn")
            if idx == self.svc_sel:
                self.put(6 + i, 1, line.ljust(self.w - 2), curses.A_REVERSE | self.c("acc"))
            else:
                self.put(6 + i, 1, line, attr)

    def service_action(self, action):
        units = self.service_view()
        if not units:
            return
        u = units[max(0, min(self.svc_sel, len(units) - 1))]
        if not self.confirm(f"systemctl {action} {u['unit']}?\n\nThis will ask for your sudo password.",
                            f"Service {action}"):
            return
        self.run_interactive(f"sudo systemctl {action} {u['unit']}", f"{action} {u['unit']}")
        if self.tasks.submit("services", core.load_services):
            self.set_status("Reloading services…", "info")

    # -- boost --------------------------------------------------------------

    def scan_apps(self):
        self.tasks.submit("apps", boost.app_groups)

    def boost_move(self, delta):
        last = len(boost.ACTIONS) + len(self.apps) - 1
        self.boost_sel = max(0, min(last, self.boost_sel + delta))

    def draw_boost(self):
        s = self.sample
        if s:
            mem, sw = s["mem"], s["swap"]
            self.put(4, 1, f"RAM available {core.human(mem['available'])} of {core.human(mem['total'])}"
                           f"   ·   swap used {core.human(sw['used'])} of {core.human(sw['total'])}",
                     self.c("info", bold=True))
        rows = [(label, note) for _, label, _, note in boost.ACTIONS]
        rows += [(f"Close {g['name'][:28]:<28} {core.human(g['mem']):>10}  ({len(g['pids'])} proc)",
                  "") for g in self.apps]
        self.boost_move(0)
        height = max(1, self.h - 10)
        self.boost_off = min(self.boost_off, self.boost_sel)
        self.boost_off = max(self.boost_off, self.boost_sel - height + 1)
        for i, (label, note) in enumerate(rows[self.boost_off:self.boost_off + height]):
            idx = self.boost_off + i
            line = f"{label:<48} {note}"
            if idx == self.boost_sel:
                self.put(6 + i, 1, line.ljust(self.w - 2), curses.A_REVERSE | self.c("acc"))
            else:
                self.put(6 + i, 1, line, self.c("title" if idx < len(boost.ACTIONS) else "dim"))
        if not self.apps:
            self.put(self.h - 3, 1, "Scanning apps…", self.c("info"))
        else:
            self.put(self.h - 3, 1, "Closing an app asks it to quit; save your work first.", self.c("dim"))

    def boost_click(self, my):
        idx = self.boost_off + my - 6
        if 6 <= my < self.h - 4 and idx < len(boost.ACTIONS) + len(self.apps):
            self.boost_sel = idx

    def boost_run(self):
        if self.boost_sel >= len(boost.ACTIONS):
            pos = self.boost_sel - len(boost.ACTIONS)
            if pos >= len(self.apps):
                return
            app = self.apps[pos]
            if self.confirm(f"Close {app['name']} ({len(app['pids'])} processes, "
                            f"{core.human(app['mem'])})?\n\nUnsaved work in it may be lost.", "Free RAM"):
                sent = boost.close_app(app["name"])
                self.set_status(f"Asked {app['name']} to quit ({sent} processes) — press r to rescan", "ok")
                self.scan_apps()
            return
        aid, label, cmd, note = boost.ACTIONS[self.boost_sel]
        if aid == "flush":
            mem = core.meminfo()
            used = mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)
            if not boost.can_flush_swap(mem.get("MemAvailable", 0), used):
                self.info_box(label, "Not safe right now: swapped data would not fit in free RAM, "
                                     "or swap is empty. Close an app first.")
                return
        if self.confirm(f"{label}?\n\n{note}\n\nThis asks for your sudo password.", "Free RAM"):
            self.run_interactive(f"sudo bash -c {shlex.quote(cmd)}", label)

    def handle_boost(self, ch):
        if ch in (curses.KEY_UP, ord("k")):
            self.boost_move(-1)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.boost_move(1)
        elif ch == curses.KEY_PPAGE:
            self.boost_move(-10)
        elif ch == curses.KEY_NPAGE:
            self.boost_move(10)
        elif ch in (10, 13, curses.KEY_ENTER):
            self.boost_run()
        elif ch == ord("r"):
            self.scan_apps()

    def control_selected(self, key):
        procs = self.proc_view()
        if not procs:
            return
        p = procs[max(0, min(self.proc_sel, len(procs) - 1))]
        pid = p["pid"]
        try:
            if key == "z":
                if pid == os.getpid() or p["comm"] in boost.PROTECTED:
                    self.set_status(f"Pausing {p['comm']} would freeze your session", "warn")
                    return
                if not self.confirm(f"Pause {p['comm']} (PID {pid})? Press c to resume.", "Pause"):
                    return
                os.kill(pid, signal.SIGSTOP)
                msg = "Paused"
            elif key == "c":
                os.kill(pid, signal.SIGCONT)
                msg = "Resumed"
            else:
                nice = os.getpriority(os.PRIO_PROCESS, pid) + (5 if key == "n" else -5)
                nice = max(-20, min(19, nice))
                os.setpriority(os.PRIO_PROCESS, pid, nice)
                msg = f"Niceness {nice} (higher = lower priority) for"
            self.set_status(f"{msg} {p['comm']} ({pid})", "ok")
        except OSError as exc:
            self.set_status(f"Not allowed: {exc.strerror}", "warn")

    # -- health -------------------------------------------------------------

    def health_lines(self):
        s = self.sample
        if not s:
            return []
        rows = []
        rows.append(("section", "HEALTH CHECKS"))
        for chk in core.health_checks(s, self.procs, self.freezes):
            mark = {"ok": "PASS", "warn": "WARN", "crit": "FAIL"}[chk["level"]]
            rows.append((chk["level"], f"[{mark}]  {chk['name']:<22} {chk['detail']}"))
        rows.append(("section", "BOOT HISTORY (freeze detection)"))
        if not self.freezes:
            rows.append(("dim", "Scanning boot history…"))
        for f in self.freezes:
            if f["current"]:
                status = "current boot"
                level = "info"
            elif f["clean"]:
                status = "clean shutdown"
                level = "ok"
            else:
                status = "UNCLEAN — freeze/crash"
                level = "crit"
            rows.append((level, f"boot {f['idx']:>3}  {_short_ts(f['first'])} → "
                                f"{_short_ts(f['last'])}  {status}"))
        reps = core.journal_repeats(self.log_lines)
        if reps:
            rows.append(("section", "LOG NOISE — most repeated messages"))
            for count, text in reps:
                level = "crit" if count >= 200 else ("warn" if count >= 50 else "dim")
                rows.append((level, f"{count:>5}×  {text[:120]}"))
        rows.append(("section", "RECOMMENDATIONS"))
        recs = core.recommendations(s)
        if not recs:
            rows.append(("ok", "Nothing to do — system looks healthy."))
        for rec in recs:
            rows.append(("warn", "• " + rec))
        if self.freezes:
            bad = [f for f in self.freezes if f["clean"] is False]
            if bad:
                rows.append(("crit", "• Freeze detected — check kernel logs in the Logs tab (filter lockup/oom)."))
        return rows

    def draw_health(self):
        rows = self.health_lines()
        self.health_off = max(0, min(self.health_off, max(0, len(rows) - 1)))
        avail = self.h - 6
        for i in range(avail):
            idx = self.health_off + i
            if idx >= len(rows):
                break
            level, text = rows[idx]
            if level == "section":
                self.put(4 + i, 1, " " + text + " ", self.c("title", bold=True))
                self.hline(4 + i, len(text) + 4, self.w - len(text) - 5, self.c("dim"))
            else:
                attr = {"ok": self.c("ok"), "warn": self.c("warn"),
                        "crit": self.c("crit", bold=True), "info": self.c("info"),
                        "dim": self.c("dim")}.get(level, 0)
                self.put(4 + i, 2, text[: self.w - 4], attr)

    # -- settings -----------------------------------------------------------

    def draw_settings(self):
        self.put(4, 2, "Settings — values apply immediately; [s] saves to ~/.config/sysmon/config.json",
                 self.c("dim"))
        y = 6
        for i, (label, key, kind, lo, hi, step, fmt) in enumerate(self.settings):
            val = self.cfg.get(key)
            if kind == "bool":
                text = "ON" if val else "OFF"
                shown = f"{label:<24} [ {text} ]"
            else:
                shown = f"{label:<24} [ {fmt.format(val)} ]"
            if i == self.set_sel:
                self.put(y + i, 2, shown.ljust(self.w - 4), curses.A_REVERSE | self.c("acc"))
            else:
                self.put(y + i, 2, shown, 0)
        y2 = y + len(self.settings) + 1
        self.put(y2, 2, "Colour mode requires no restart. Interval range 0.5–10 s.", self.c("dim"))
        self.put(y2 + 1, 2, "Thresholds control the alert line at the bottom and Health checks.", self.c("dim"))
        self.put(y2 + 3, 2, f"Config file: {CONFIG_FILE}", self.c("dim"))
        self.put(y2 + 4, 2, f"History CSV: {HISTORY_FILE}", self.c("dim"))

    def settings_change(self, delta):
        label, key, kind, lo, hi, step, fmt = self.settings[self.set_sel]
        if kind == "bool":
            if delta:
                self.cfg[key] = not self.cfg.get(key)
                if key == "color":
                    self.mono = not self.cfg[key]
            return
        val = float(self.cfg.get(key, lo)) + delta * step
        val = max(lo, min(hi, val))
        self.cfg[key] = int(val) if kind == "int" else round(val, 1)

    # -- input --------------------------------------------------------------

    def handle(self, ch):
        # mouse
        if ch == curses.KEY_MOUSE:
            try:
                _, mx, my, _, bstate = curses.getmouse()
            except curses.error:
                return
            wheel_up = bool(bstate & curses.BUTTON4_PRESSED)
            wheel_down = bool(bstate & curses.BUTTON5_PRESSED)
            if wheel_up or wheel_down:
                if self.tab != 0:
                    self.scroll(-3 if wheel_up else 3)
                return
            if my == 2:
                for x0, x1, idx in self.tab_spans:
                    if x0 <= mx < x1:
                        self.tab = idx
                        if idx == 8:
                            self.scan_apps()
                        return
            if bstate & curses.BUTTON1_DOUBLE_CLICKED:
                if self.tab == 1:
                    self.click(my)
                    self.proc_info()
                return
            if bstate & curses.BUTTON1_CLICKED:
                self.click(my)
            return

        if ch == curses.KEY_RESIZE:
            return
        if ch == ord("q"):
            self.running = False
            return
        if ch in (9,):  # Tab
            self.tab = (self.tab + 1) % len(TABS)
            return
        if ch == curses.KEY_BTAB:
            self.tab = (self.tab - 1) % len(TABS)
            return
        if ord("1") <= ch <= ord("9"):
            self.tab = ch - ord("1")
            if self.tab == 8:
                self.scan_apps()
            return
        if ch == ord("w"):
            name = boost.cycle_power_profile()
            self.set_status(f"Power mode: {name}" if name else "Power mode unavailable",
                            "ok" if name else "warn")
            return
        if ch == ord("?"):
            self.help_overlay()
            return
        if ch == ord("e"):
            self.export()
            return
        if ch == ord("p"):
            self.paused = not self.paused
            self.set_status("Paused" if self.paused else "Resumed", "info")
            return
        if ch in (ord("+"), ord("=")):
            self.cfg["interval"] = min(10.0, float(self.cfg["interval"]) + 0.5)
            return
        if ch in (ord("-"), ord("_")):
            self.cfg["interval"] = max(0.5, float(self.cfg["interval"]) - 0.5)
            return

        if self.tab == 0:
            if ch in (ord("r"), ord("R")):
                self.refresh_data()
                self.set_status("Refreshed", "info")
        elif self.tab == 1:
            self.handle_processes(ch)
        elif self.tab == 2:
            if ch == ord("s"):
                self.scan_disks()
            elif ch == ord("r"):
                self.scan_disks()
            elif ch in (curses.KEY_UP, ord("k")):
                self.disk_off = max(0, self.disk_off - 1)
            elif ch in (curses.KEY_DOWN, ord("j")):
                self.disk_off += 1
        elif self.tab == 3:
            self.handle_cleanup(ch)
        elif self.tab == 4:
            self.handle_logs(ch)
        elif self.tab == 5:
            self.handle_services(ch)
        elif self.tab == 6:
            if ch == ord("s"):
                if self.tasks.submit("freezes", core.scan_freezes):
                    self.set_status("Rescanning boot history…", "info")
            elif ch == ord("r"):
                self.refresh_data()
                if self.tasks.submit("freezes", core.scan_freezes):
                    self.set_status("Refreshing health…", "info")
            elif ch in (curses.KEY_UP, ord("k")):
                self.health_off = max(0, self.health_off - 1)
            elif ch in (curses.KEY_DOWN, ord("j")):
                self.health_off += 1
            elif ch == curses.KEY_PPAGE:
                self.health_off = max(0, self.health_off - 10)
            elif ch == curses.KEY_NPAGE:
                self.health_off += 10
        elif self.tab == 7:
            self.handle_settings(ch)
        elif self.tab == 8:
            self.handle_boost(ch)

    def scroll(self, delta):
        if self.tab == 8:
            self.boost_move(delta)
        elif self.tab == 1:
            procs = self.proc_view()
            self.proc_sel = max(0, min(max(0, len(procs) - 1), self.proc_sel + delta))
        elif self.tab == 2:
            self.disk_off = max(0, self.disk_off + delta)
        elif self.tab == 3 and self.clean_cats:
            self.clean_sel = max(0, min(len(self.clean_cats) - 1, self.clean_sel + delta))
        elif self.tab == 5 and self.svc_lines:
            self.svc_sel = max(0, min(len(self.service_view()) - 1, self.svc_sel + delta))
        elif self.tab == 6:
            self.health_off = max(0, self.health_off + delta)
        elif self.tab == 4:
            if self.log_off > (1 << 29):
                self.log_off = self.log_bottom()
            self.log_off = max(0, self.log_off + delta)

    def click(self, my):
        row = my - 6
        if row < 0:
            return
        if self.tab == 8:
            self.boost_click(my)
        elif self.tab == 1:
            procs = self.proc_view()
            idx = self.proc_off + row
            if idx < len(procs):
                self.proc_sel = idx
        elif self.tab == 2:
            self.disk_off = max(0, self.disk_off + (3 if my > self.h // 2 else -3))
        elif self.tab == 3 and self.clean_cats:
            idx = self.clean_off + row
            if idx < len(self.clean_cats):
                self.clean_sel = idx
                cat = self.clean_cats[idx]
                if cat["id"] in self.clean_checked:
                    self.clean_checked.discard(cat["id"])
                else:
                    self.clean_checked.add(cat["id"])
        elif self.tab == 5:
            units = self.service_view()
            idx = self.svc_off + row
            if idx < len(units):
                self.svc_sel = idx

    def handle_processes(self, ch):
        procs = self.proc_view()
        page = max(1, self.h - 10)
        if ch == curses.KEY_UP:
            self.proc_sel = max(0, self.proc_sel - 1)
        elif ch == curses.KEY_DOWN:
            self.proc_sel = min(max(0, len(procs) - 1), self.proc_sel + 1)
        elif ch == curses.KEY_PPAGE:
            self.proc_sel = max(0, self.proc_sel - page)
        elif ch == curses.KEY_NPAGE:
            self.proc_sel = min(max(0, len(procs) - 1), self.proc_sel + page)
        elif ch == curses.KEY_HOME:
            self.proc_sel = 0
        elif ch == curses.KEY_END:
            self.proc_sel = max(0, len(procs) - 1)
        elif ch == ord("s"):
            order = ["cpu", "mem", "pid", "name"]
            self.proc_sort = order[(order.index(self.proc_sort) + 1) % len(order)]
            self.proc_sel = 0
        elif ch == ord("R"):
            self.proc_rev = not self.proc_rev
        elif ch == ord("/"):
            text = self.prompt("filter: ")
            if text is not None:
                self.proc_filter = text.strip()
                self.proc_sel = 0
        elif ch == 27:
            self.proc_filter = ""
        elif ch == ord("k"):
            self.kill_selected(15)
        elif ch == ord("K"):
            self.kill_selected(9)
        elif ch in (ord("z"), ord("c"), ord("n"), ord("N")):
            self.control_selected(chr(ch))
        elif ch in (10, 13, curses.KEY_ENTER, ord("i")):
            self.proc_info()
        elif ch == ord("r"):
            self.refresh_data()

    def proc_info(self):
        procs = self.proc_view()
        if not procs:
            return
        p = procs[max(0, min(self.proc_sel, len(procs) - 1))]
        pid = p["pid"]
        status = core.read(f"/proc/{pid}/status")
        fields = {}
        for line in status.splitlines():
            if ":" in line:
                key, val = line.split(":", 1)
                fields[key.strip()] = val.strip()
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            exe = "?"
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            cwd = "?"
        lines = [
            f"PID:       {pid}",
            f"User:      {p['user']}",
            f"State:     {p['state']}",
            f"Name:      {p['comm']}",
            f"CPU:       {p['cpu']:.1f}%",
            f"Memory:    {core.human(p['rss'])}  ({p['mem']:.1f}%)",
            f"Threads:   {fields.get('Threads', '?')}",
            f"Parent:    {fields.get('PPid', '?')}",
            f"VM size:   {fields.get('VmSize', '?')}   peak {fields.get('VmPeak', '?')}",
            f"Exe:       {exe}",
            f"Working:   {cwd}",
            "",
            "Command line:",
            p["cmd"],
        ]
        self.info_box(f"Process {pid}", "\n".join(lines))

    def handle_cleanup(self, ch):
        cats = self.clean_cats or []
        page = max(1, self.h - 10)
        if ch in (curses.KEY_UP, ord("k")):
            self.clean_sel = max(0, self.clean_sel - 1)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.clean_sel = min(max(0, len(cats) - 1), self.clean_sel + 1)
        elif ch == curses.KEY_PPAGE:
            self.clean_sel = max(0, self.clean_sel - page)
        elif ch == curses.KEY_NPAGE:
            self.clean_sel = min(max(0, len(cats) - 1), self.clean_sel + page)
        elif ch == ord(" "):
            if cats:
                cat = cats[self.clean_sel]
                if cat["id"] in self.clean_checked:
                    self.clean_checked.discard(cat["id"])
                else:
                    self.clean_checked.add(cat["id"])
        elif ch == ord("a"):
            for cat in cats:
                if cat["risk"] == "safe":
                    self.clean_checked.add(cat["id"])
        elif ch == ord("n"):
            self.clean_checked.clear()
        elif ch == ord("c"):
            self.clean_action()
        elif ch == ord("f"):
            self.clean_checked = {c["id"] for c in cats if c["risk"] == "safe" and c["size"]}
            self.clean_action()
        elif ch == ord("s"):
            if self.tasks.submit("cleanup", core.cleanup_categories):
                self.set_status("Rescanning cleanup candidates…", "info")
        elif ch == ord("i"):
            if cats:
                cat = cats[self.clean_sel]
                self.clean_note = cat.get("note", "") or "no description"
                paths = cat.get("paths") or []
                detail = f"{cat['name']}: {cat.get('note', '')}"
                if paths:
                    detail += f"\n\n{len(paths)} path(s):\n" + "\n".join(paths[:8])
                if cat.get("cmd"):
                    detail += f"\n\nCommand:\n{cat['cmd']}"
                self.info_box("Category info", detail)

    def handle_logs(self, ch):
        filters = ["all", "errors", "oom", "lockup", "gpu", "disk", "temp"]
        page = max(1, self.h - 10)
        if self.log_off > (1 << 29):
            self.log_off = self.log_bottom()
        if ch in (curses.KEY_UP, ord("k")):
            self.log_off = max(0, self.log_off - 1)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.log_off += 1
        elif ch == curses.KEY_PPAGE:
            self.log_off = max(0, self.log_off - page)
        elif ch == curses.KEY_NPAGE:
            self.log_off += page
        elif ch == curses.KEY_HOME:
            self.log_off = 0
        elif ch in (curses.KEY_END, ord("G")):
            self.log_off = 1 << 30
        elif ch == ord("f"):
            self.log_filter = filters[(filters.index(self.log_filter) + 1) % len(filters)]
            self.log_off = 1 << 30
        elif ch == ord("/"):
            text = self.prompt("log search: ")
            if text is not None:
                self.log_search = text.strip()
                self.log_off = 1 << 30
        elif ch == 27:
            self.log_search = ""
            self.log_off = 1 << 30
        elif ch == ord("r"):
            self.reload_logs()

    def handle_services(self, ch):
        units = self.service_view()
        page = max(1, self.h - 10)
        if ch in (curses.KEY_UP, ord("k")):
            self.svc_sel = max(0, self.svc_sel - 1)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.svc_sel = min(max(0, len(units) - 1), self.svc_sel + 1)
        elif ch == curses.KEY_PPAGE:
            self.svc_sel = max(0, self.svc_sel - page)
        elif ch == curses.KEY_NPAGE:
            self.svc_sel = min(max(0, len(units) - 1), self.svc_sel + page)
        elif ch == ord("/"):
            text = self.prompt("service filter: ")
            if text is not None:
                self.svc_filter = text.strip()
                self.svc_sel = 0
        elif ch == 27:
            self.svc_filter = ""
        elif ch == ord("u"):
            self.service_action("start")
        elif ch == ord("x"):
            self.service_action("stop")
        elif ch == ord("t"):
            self.service_action("restart")
        elif ch == ord("r"):
            if self.tasks.submit("services", core.load_services):
                self.set_status("Reloading services…", "info")

    def handle_settings(self, ch):
        if ch in (curses.KEY_UP, ord("k")):
            self.set_sel = max(0, self.set_sel - 1)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.set_sel = min(len(self.settings) - 1, self.set_sel + 1)
        elif ch in (curses.KEY_LEFT, ord("-")):
            self.settings_change(-1)
        elif ch in (curses.KEY_RIGHT, ord("+")):
            self.settings_change(1)
        elif ch in (10, 13, curses.KEY_ENTER, ord(" ")):
            label, key, kind, lo, hi, step, fmt = self.settings[self.set_sel]
            if kind == "bool":
                self.settings_change(1)
            else:
                text = self.prompt(f"{label} ({lo:g}–{hi:g}): ")
                if text:
                    try:
                        val = float(text)
                    except ValueError:
                        self.set_status("Not a number", "warn")
                    else:
                        val = max(lo, min(hi, val))
                        self.cfg[key] = int(val) if kind == "int" else round(val, 1)
                        self.set_status(f"{label} = {fmt.format(self.cfg[key])}", "ok")
        elif ch == ord("s"):
            save_config(self.cfg)
            self.set_status("Settings saved", "ok")

    # -- modals -------------------------------------------------------------

    def _restore_timeout(self):
        self.scr.timeout(100)
        try:
            curses.curs_set(0)
        except curses.error:
            pass

    def confirm(self, message, title="Confirm"):
        lines = _wrap(message, max(20, min(self.w - 8, 72)))
        h = min(self.h - 2, len(lines) + 6)
        w = min(self.w - 2, max(50, max((len(x) for x in lines), default=0) + 6))
        y = max(1, (self.h - h) // 2)
        x = max(1, (self.w - w) // 2)
        self.scr.timeout(-1)
        try:
            while True:
                self.box(y, x, h, w, title)
                for i, line in enumerate(lines[: h - 5]):
                    self.put(y + 2 + i, x + 2, line, 0)
                hint = "[y] yes     [n] no"
                self.put(y + h - 2, x + (w - len(hint)) // 2, hint, self.c("title", bold=True))
                self.scr.refresh()
                ch = self.scr.getch()
                if ch in (ord("y"), ord("Y")):
                    return True
                if ch in (ord("n"), ord("N"), 27, ord("q")):
                    return False
        finally:
            self._restore_timeout()

    def info_box(self, title, message):
        w = max(40, min(self.w - 4, 88))
        inner = w - 4
        lines = []
        for part in message.splitlines():
            lines.extend(_wrap(part, inner) or [""])
        h = max(6, min(self.h - 2, len(lines) + 4))
        y = max(1, (self.h - h) // 2)
        x = max(1, (self.w - w) // 2)
        self.scr.timeout(-1)
        try:
            while True:
                self.box(y, x, h, w, title)
                for i, line in enumerate(lines[: h - 3]):
                    self.put(y + 1 + i, x + 2, line, 0, width=inner)
                self.put(y + h - 2, x + 2, "press any key", self.c("dim"))
                self.scr.refresh()
                self.scr.getch()
                return
        finally:
            self._restore_timeout()

    def prompt(self, label):
        self.scr.timeout(-1)
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        buf = ""
        try:
            while True:
                self.put(self.h - 1, 1, " " * max(0, self.w - 2))
                self.put(self.h - 1, 1, label + buf, self.c("info", bold=True))
                self.scr.move(self.h - 1, min(self.w - 2, 1 + len(label) + len(buf)))
                self.scr.refresh()
                ch = self.scr.getch()
                if ch in (10, 13, curses.KEY_ENTER):
                    return buf
                if ch == 27:
                    return None
                if ch in (8, 127, curses.KEY_BACKSPACE):
                    buf = buf[:-1]
                elif 32 <= ch < 127:
                    buf += chr(ch)
                elif ch == curses.KEY_RESIZE:
                    self.h, self.w = self.scr.getmaxyx()
        finally:
            self._restore_timeout()

    def help_overlay(self):
        rows = [
            "GLOBAL",
            "  q quit · Tab next · Shift+Tab previous · 1–9 jump to tab · w power mode",
            "  r reload · p pause · + / - refresh interval · e export · ? help",
            "",
            "DASHBOARD   CPU · RAM · swap · PSI · GPU · temps · disks · top procs",
            "PROCESSES   ↑↓ · s sort · / filter · i info · k TERM · K KILL",
            "DISKS       s scan home for largest dirs/files · ↑↓ scroll",
            "CLEANUP     space check · a safe · n none · c clean · i info",
            "LOGS        ↑↓ · f filter · / search · r reload · G newest",
            "SERVICES    ↑↓ · / filter · u start · x stop · t restart (sudo)",
            "HEALTH      checks · boot/freeze history · recommendations",
            "SETTINGS    ↑↓ field · ←→ change · enter toggle/edit · s save",
            "BOOST       free RAM: enter runs an action or closes an app · r rescan",
            "            processes: z pause · c resume · n/N priority   cleanup: f all safe",
            "",
            "Data: /proc · /sys · nvidia-smi · sensors · journalctl · systemctl",
            "History CSV: ~/.local/share/sysmon/history.csv",
        ]
        h = max(6, min(self.h - 2, len(rows) + 3))
        w = min(self.w - 2, max(60, min(96, max(len(r) for r in rows) + 4)))
        y = max(1, (self.h - h) // 2)
        x = max(1, (self.w - w) // 2)
        self.scr.timeout(-1)
        try:
            self.scr.erase()
            self.box(y, x, h, w, "SYSMON HELP")
            for i, line in enumerate(rows[: h - 3]):
                attr = self.c("title", bold=True) if line and not line.startswith(" ") else 0
                self.put(y + 1 + i, x + 2, line, attr, width=w - 4)
            self.put(y + h - 2, x + 2, "press any key", self.c("dim"))
            self.scr.refresh()
            self.scr.getch()
        finally:
            self._restore_timeout()

    # -- external -----------------------------------------------------------

    def run_interactive(self, cmd, label=""):
        try:
            curses.def_prog_mode()
            curses.endwin()
        except curses.error:
            pass
        print(f"\n── {label or 'command'} ──")
        print(f"$ {cmd}\n")
        try:
            subprocess.call(cmd, shell=True)
        except Exception as exc:  # noqa: BLE001
            print(f"\nerror: {exc}")
        try:
            input("\nPress Enter to return to sysmon…")
        except EOFError:
            pass
        try:
            curses.reset_prog_mode()
            self.scr.clear()
            self.scr.refresh()
        except curses.error:
            pass
        self._restore_timeout()
        self.set_status(f"Ran: {label or cmd}", "info")

    # -- export -------------------------------------------------------------

    def export(self):
        if not self.sample:
            self.set_status("No data to export yet", "warn")
            return
        try:
            report = core.build_report(
                self.sample, self.procs,
                self.tasks.results.get("cleanup") or self.clean_cats,
                self.freezes or None,
                self.tasks.results.get("journal"),
            )
            path = os.path.join(HOME, f"sysmon-report-{time.strftime('%Y%m%d-%H%M%S')}.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(report)
            self.set_status(f"Report saved: {path}", "ok")
        except OSError as exc:
            self.set_status(f"export failed: {exc}", "crit")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _short_ts(stamp: str) -> str:
    match = re.match(r"\w{3} (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2})", stamp)
    if match:
        return f"{match.group(1)[5:]} {match.group(2)}"
    return stamp[:16]


def _wrap(text, width):
    words = text.replace("\n", " \n ").split(" ")
    lines = []
    cur = ""
    for word in words:
        if word == "\n":
            lines.append(cur)
            cur = ""
            continue
        if not cur:
            cur = word
        elif len(cur) + 1 + len(word) <= width:
            cur += " " + word
        else:
            lines.append(cur)
            cur = word
    if cur or not lines:
        lines.append(cur)
    return lines


def _parse_du(text):
    text = text.strip()
    if not text:
        raise ValueError
    num = text.split()[0]
    units = {"B": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
    if num[-1].upper() in units and not num[-1].isdigit():
        return int(float(num[:-1]) * units[num[-1].upper()])
    return int(float(num))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sysmon",
        description="Full-featured system monitor & cleaner TUI",
    )
    parser.add_argument("--interval", type=float, help="refresh interval in seconds")
    parser.add_argument("--no-history", action="store_true", help="do not write history CSV")
    parser.add_argument("--report", action="store_true", help="print a markdown report and exit")
    parser.add_argument("--json", action="store_true", help="print JSON snapshot and exit")
    parser.add_argument("--check", action="store_true", help="verify all collectors and exit")
    parser.add_argument("--guard", action="store_true", help="run the background guard")
    parser.add_argument("--version", action="version", version=f"sysmon {VERSION}")
    args = parser.parse_args(argv)

    locale.setlocale(locale.LC_ALL, "")

    if args.guard:
        import sysmon_guard
        return sysmon_guard.main()

    if args.check:
        sampler = core.Sampler()
        sampler.collect()
        time.sleep(0.6)
        sample = sampler.collect()
        print(f"host      {sample['host']} ({sample['kernel']})")
        print(f"cpu       {len(sample['cores'])} cores, {sample['cpu']:.1f}% busy")
        print(f"memory    {core.human(sample['mem']['total'])} total")
        print(f"disks     {len(sample['disks'])} filesystems")
        print(f"temps     cpu={sample['temps'].get('cpu')} nvme={sample['temps'].get('nvme')}")
        gpu = sample["gpu"]
        print(f"gpu       {'ok: ' + gpu.get('name', '?') if gpu.get('ok') else 'unavailable'}")
        print(f"procs     {len(sample['procs'])}")
        print(f"psi       {'ok' if sample['psi'] else 'missing'}")
        print(f"journal   {len(core.load_journal(50))} lines")
        print(f"services  {len(core.load_services())} units")
        print(f"freezes   {len(core.scan_freezes())} boots")
        print("check complete")
        return 0

    if args.report or args.json:
        sampler = core.Sampler()
        sampler.collect()
        time.sleep(0.6)
        sample = sampler.collect()
        if args.json:
            sample["procs"] = sample["procs"][:30]
            print(json.dumps(sample, indent=2))
        else:
            print(core.build_report(sample, sample["procs"], core.cleanup_categories(),
                                    core.scan_freezes(), core.load_journal(200)))
        return 0

    try:
        curses.wrapper(lambda scr: App(scr, args.interval, args.no_history).run())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
