#!/usr/bin/env python3
"""sysmon_core — collectors, cleanup engine and reporting for sysmon.

Pure standard library. Every function is safe to call from any thread.
"""
from __future__ import annotations

import glob
import json
import os
import pwd
import re
import shutil
import subprocess
import time

HOME = os.path.expanduser("~")
CLK_TCK = os.sysconf("SC_CLK_TCK")
PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def human(n, suffix: str = "B") -> str:
    """1536 -> '1.5 KB'."""
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "n/a"
    if n < 0:
        return "-" + human(-n, suffix)
    for unit in ("", "K", "M", "G", "T", "P"):
        if n < 1024 or unit == "P":
            if not unit:
                return f"{n:.0f} {suffix}".strip()
            return f"{n:.1f} {unit}{suffix}"
        n /= 1024.0
    return f"{n:.1f} E{suffix}"


def human_speed(bps) -> str:
    return human(bps, "B/s")


def read(path: str, default: str = "") -> str:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def read_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return b""


def run(cmd, timeout: float = 8.0) -> str:
    """Run a command, never raise, return stdout."""
    try:
        proc = subprocess.run(
            cmd,
            shell=isinstance(cmd, str),
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        return proc.stdout or ""
    except Exception:
        return ""


def utcstamp() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def percent(part, total) -> float:
    try:
        if not total:
            return 0.0
        return max(0.0, min(100.0, part * 100.0 / total))
    except TypeError:
        return 0.0


# ---------------------------------------------------------------------------
# /proc collectors
# ---------------------------------------------------------------------------

def meminfo() -> dict:
    info = {}
    for line in read("/proc/meminfo").splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        bits = val.strip().split()
        if not bits:
            continue
        try:
            info[key] = int(bits[0]) * 1024
        except ValueError:
            continue
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    used = max(0, total - avail)
    return {
        "total": total,
        "available": avail,
        "used": used,
        "free": info.get("MemFree", 0),
        "buffers": info.get("Buffers", 0),
        "cached": info.get("Cached", 0),
        "dirty": info.get("Dirty", 0),
        "swap_total": info.get("SwapTotal", 0),
        "swap_free": info.get("SwapFree", 0),
        "swap_used": max(0, info.get("SwapTotal", 0) - info.get("SwapFree", 0)),
    }


def psi() -> dict:
    out = {}
    for name in ("cpu", "io", "memory"):
        vals = {}
        for line in read(f"/proc/pressure/{name}").splitlines():
            parts = line.split()
            if not parts:
                continue
            kind = parts[0]
            data = {}
            for tok in parts[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    try:
                        data[k] = float(v)
                    except ValueError:
                        pass
            vals[kind] = data
        out[name] = vals
    return out


def loadavg():
    parts = read("/proc/loadavg").split()
    try:
        return [float(parts[0]), float(parts[1]), float(parts[2])], int(parts[3].split("/")[1])
    except (IndexError, ValueError):
        return [0.0, 0.0, 0.0], 0


def uptime() -> float:
    try:
        return float(read("/proc/uptime").split()[0])
    except (IndexError, ValueError):
        return 0.0


def fmt_uptime(seconds: float) -> str:
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d}d {h}h {m}m"
    if h:
        return f"{h}h {m}m {s}s"
    return f"{m}m {s}s"


def cpu_times():
    line = read("/proc/stat").splitlines()
    if not line:
        return None
    vals = [int(x) for x in line[0].split()[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    return sum(vals), idle


def core_times():
    cores = []
    for line in read("/proc/stat").splitlines():
        if re.match(r"^cpu\d+\s", line):
            vals = [int(x) for x in line.split()[1:]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            cores.append((sum(vals), idle))
    return cores


def cpu_freq() -> dict:
    vals = []
    for path in glob.glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_cur_freq"):
        raw = read(path).strip()
        try:
            vals.append(int(raw) / 1000.0)
        except ValueError:
            continue
    gov = read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").strip()
    return {
        "mhz": vals,
        "avg": (sum(vals) / len(vals)) if vals else None,
        "max": max(vals) if vals else None,
        "governor": gov or None,
    }


def net_counters():
    rx = tx = 0
    for line in read("/proc/net/dev").splitlines()[2:]:
        if ":" not in line:
            continue
        name, data = line.split(":", 1)
        if name.strip() in ("lo",):
            continue
        fields = data.split()
        if len(fields) < 9:
            continue
        try:
            rx += int(fields[0])
            tx += int(fields[8])
        except ValueError:
            pass
    return rx, tx


def disk_counters():
    read_s = write_s = 0
    for line in read("/proc/diskstats").splitlines():
        parts = line.split()
        if len(parts) < 10:
            continue
        name = parts[2]
        if not re.match(r"^(nvme\d+n\d+|sd[a-z]+|vd[a-z]+)$", name):
            continue
        try:
            read_s += int(parts[5])
            write_s += int(parts[9])
        except ValueError:
            pass
    return read_s * 512, write_s * 512


def real_mounts() -> list:
    types = {
        "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat",
        "exfat", "ntfs", "ntfs3", "zfs",
    }
    seen = set()
    out = []
    for line in read("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
        if fstype not in types or mnt in seen:
            continue
        seen.add(mnt)
        try:
            st = os.statvfs(mnt)
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        if total <= 0:
            continue
        free = st.f_bavail * st.f_frsize
        avail_inodes = st.f_favail
        total_inodes = st.f_files
        out.append({
            "device": dev,
            "mount": mnt,
            "fstype": fstype,
            "total": total,
            "free": free,
            "used": total - st.f_bfree * st.f_frsize,
            "pct": percent(total - st.f_bfree * st.f_frsize, total),
            "inodes_total": total_inodes,
            "inodes_avail": avail_inodes,
            "inodes_pct": percent(total_inodes - avail_inodes, total_inodes) if total_inodes else 0.0,
        })
    out.sort(key=lambda m: (m["mount"] != "/", m["mount"]))
    return out


# ---------------------------------------------------------------------------
# temperatures / GPU
# ---------------------------------------------------------------------------

def _sysfs_temps() -> dict:
    out = {}
    for hw in glob.glob("/sys/class/hwmon/hwmon*"):
        name = read(os.path.join(hw, "name")).strip() or os.path.basename(hw)
        for inp in sorted(glob.glob(os.path.join(hw, "temp*_input"))):
            raw = read(inp).strip()
            if not raw:
                continue
            try:
                val = int(raw) / 1000.0
            except ValueError:
                continue
            label = read(inp.replace("_input", "_label")).strip() or os.path.basename(inp)
            out[f"{name}|{label}"] = val
    return out


def read_temps() -> dict:
    raw = {}
    out = run(["sensors", "-j"], timeout=3)
    if out.strip():
        try:
            data = json.loads(out)
            for chip, values in data.items():
                for label, obj in values.items():
                    if not isinstance(obj, dict):
                        continue
                    for key, val in obj.items():
                        if key.endswith("_input") and isinstance(val, (int, float)):
                            raw[f"{chip}|{label}"] = float(val)
        except Exception:
            raw = {}
    if not raw:
        raw = _sysfs_temps()

    res = {"cpu": None, "core_max": None, "nvme": None, "other": []}
    for key, val in raw.items():
        chip, _, label = key.partition("|")
        low_chip = chip.lower()
        low_label = label.lower()
        if low_label in ("package id 0", "tctl", "tdie"):
            res["cpu"] = val if res["cpu"] is None else max(res["cpu"], val)
        elif low_label.startswith("core "):
            res["core_max"] = val if res["core_max"] is None else max(res["core_max"], val)
        if "nvme" in low_chip and ("composite" in low_label or low_label.startswith("temp")):
            res["nvme"] = val if res["nvme"] is None else max(res["nvme"], val)
        if low_label not in ("package id 0", "tctl", "tdie") and not low_label.startswith("core "):
            if not ("nvme" in low_chip and "composite" in low_label):
                res["other"].append((f"{chip} {label}", val))
    return res


def read_gpu() -> dict:
    fields = (
        "name,utilization.gpu,memory.used,memory.total,temperature.gpu,"
        "power.draw,power.limit,fan.speed,clocks.sm,driver_version"
    )
    out = run(["nvidia-smi", f"--query-gpu={fields}", "--format=csv,noheader,nounits"], timeout=3)
    line = out.strip().splitlines()[0] if out.strip() else ""
    if not line:
        return {"ok": False}
    parts = [p.strip() for p in line.split(",")]

    def num(i):
        try:
            return float(parts[i])
        except (IndexError, ValueError):
            return None

    return {
        "ok": True,
        "name": parts[0] if parts else "GPU",
        "util": num(1),
        "mem_used": (num(2) or 0) * 1024 * 1024,
        "mem_total": (num(3) or 0) * 1024 * 1024,
        "temp": num(4),
        "power": num(5),
        "power_limit": num(6),
        "fan": num(7),
        "clock": num(8),
        "driver": parts[9] if len(parts) > 9 else "?",
    }


# ---------------------------------------------------------------------------
# processes
# ---------------------------------------------------------------------------

class ProcessSampler:
    def __init__(self):
        self.prev = {}
        self.prev_time = time.time()
        self._user_cache = {}

    def _user(self, uid: int) -> str:
        if uid not in self._user_cache:
            try:
                self._user_cache[uid] = pwd.getpwuid(uid).pw_name
            except KeyError:
                self._user_cache[uid] = str(uid)
        return self._user_cache[uid]

    def collect(self, mem_total: int) -> list:
        now = time.time()
        dt = max(now - self.prev_time, 0.05)
        procs = []
        new_prev = {}

        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            stat = read_bytes(f"/proc/{pid}/stat")
            if not stat:
                continue
            try:
                text = stat.decode("utf-8", "replace")
                rp = text.rfind(")")
                lp = text.find("(")
                if rp < 0 or lp < 0:
                    continue
                comm = text[lp + 1:rp]
                rest = text[rp + 2:].split()
                if len(rest) < 22:
                    continue
                state = rest[0]
                ticks = int(rest[11]) + int(rest[12])
                rss = int(rest[21]) * PAGE_SIZE
            except (ValueError, IndexError):
                continue

            new_prev[pid] = ticks
            old = self.prev.get(pid, ticks)
            cpu = (ticks - old) / CLK_TCK / dt * 100.0
            if cpu < 0:
                cpu = 0.0

            status = read(f"/proc/{pid}/status")
            uid = 0
            uid_match = re.search(r"^Uid:\s+(\d+)", status, re.M)
            if uid_match:
                uid = int(uid_match.group(1))
            cmd = read_bytes(f"/proc/{pid}/cmdline").replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            if not cmd:
                cmd = f"[{comm}]"

            procs.append({
                "pid": pid,
                "user": self._user(uid),
                "comm": comm,
                "cmd": cmd[:400],
                "cpu": cpu,
                "rss": rss,
                "mem": percent(rss, mem_total),
                "state": state,
            })

        self.prev = new_prev
        self.prev_time = now
        procs.sort(key=lambda p: p["cpu"], reverse=True)
        return procs


# ---------------------------------------------------------------------------
# main sampler
# ---------------------------------------------------------------------------

class Sampler:
    def __init__(self):
        self.prev_cpu = cpu_times()
        self.prev_cores = core_times()
        self.prev_net = net_counters()
        self.prev_disk = disk_counters()
        self.prev_time = time.time()
        self.gpu_cache = (0.0, {"ok": False})
        self.temp_cache = (0.0, {})
        self.proc = ProcessSampler()

    def collect(self) -> dict:
        now = time.time()
        dt = max(now - self.prev_time, 0.05)

        cur_cpu = cpu_times()
        if cur_cpu and self.prev_cpu:
            dtotal = cur_cpu[0] - self.prev_cpu[0]
            didle = cur_cpu[1] - self.prev_cpu[1]
            cpu_pct = percent(dtotal - didle, dtotal)
        else:
            cpu_pct = 0.0
        self.prev_cpu = cur_cpu

        cur_cores = core_times()
        cores = []
        if len(cur_cores) == len(self.prev_cores):
            for (t0, i0), (t1, i1) in zip(self.prev_cores, cur_cores):
                dtot = t1 - t0
                cores.append(percent(dtot - (i1 - i0), dtot))
        self.prev_cores = cur_cores

        cur_net = net_counters()
        rx = max(0, cur_net[0] - self.prev_net[0]) / dt
        tx = max(0, cur_net[1] - self.prev_net[1]) / dt
        self.prev_net = cur_net

        cur_disk = disk_counters()
        dread = max(0, cur_disk[0] - self.prev_disk[0]) / dt
        dwrite = max(0, cur_disk[1] - self.prev_disk[1]) / dt
        self.prev_disk = cur_disk
        self.prev_time = now

        if now - self.gpu_cache[0] > 2.0:
            self.gpu_cache = (now, read_gpu())
        if now - self.temp_cache[0] > 2.0:
            self.temp_cache = (now, read_temps())

        mem = meminfo()
        loads, running = loadavg()
        procs = self.proc.collect(mem["total"])

        return {
            "time": now,
            "host": os.uname().nodename,
            "kernel": os.uname().release,
            "uptime": uptime(),
            "load": loads,
            "nproc": os.cpu_count() or 1,
            "procs_running": running,
            "freq": cpu_freq(),
            "cpu": cpu_pct,
            "cores": cores,
            "mem": mem,
            "swap": {
                "total": mem["swap_total"],
                "used": mem["swap_used"],
                "free": mem["swap_free"],
                "pct": percent(mem["swap_used"], mem["swap_total"]) if mem["swap_total"] else 0.0,
            },
            "psi": psi(),
            "net": {"rx": rx, "tx": tx},
            "diskio": {"read": dread, "write": dwrite},
            "disks": real_mounts(),
            "temps": self.temp_cache[1],
            "gpu": self.gpu_cache[1],
            "procs": procs,
        }


# ---------------------------------------------------------------------------
# journal / services / freeze detection
# ---------------------------------------------------------------------------

def load_journal(limit: int = 800) -> list:
    out = run(["journalctl", "-b", "-p", "4", "-n", str(limit), "--no-pager", "-o", "short-iso"], timeout=15)
    lines = [ln for ln in out.splitlines() if ln.strip()]
    return lines[-limit:]


def filter_journal(lines: list, mode: str) -> list:
    if mode == "all":
        return lines
    patterns = {
        "errors": ("error", "fail", "critical", "crit", "panic", "denied", "segfault",
                    "oom", "crash", "died", "exception", "traceback", "timed out"),
        "oom": ("oom", "out of memory", "killed process"),
        "lockup": ("lockup", "hung task", "blocked for more than", "watchdog", "stall"),
        "gpu": ("nvidia", "nvrm", "xid", "drm", "gpu"),
        "disk": ("nvme", "i/o error", "ext4", "btrfs", "ata", "smart"),
        "temp": ("thermal", "throttl", "temperature"),
    }
    pats = patterns.get(mode)
    if not pats:
        return lines
    return [ln for ln in lines if any(p in ln.lower() for p in pats)]


def _journal_body(line: str) -> str:
    match = re.match(r"^\S+\s+\S+\s+(.*)$", line)
    return (match.group(1) if match else line).strip()


def _journal_key(line: str) -> str:
    return re.sub(r"\[\d+\]|\b\d+\b", "#", _journal_body(line))[:140]


def journal_repeats(lines, limit: int = 3, min_count: int = 5) -> list:
    """Group journal lines by message body (timestamp/host/PID removed)."""
    counts = {}
    texts = {}
    for line in lines:
        body = _journal_body(line)
        key = _journal_key(line)
        counts[key] = counts.get(key, 0) + 1
        texts[key] = body
    rows = [(count, texts[key]) for key, count in counts.items() if count >= min_count]
    rows.sort(key=lambda item: (-item[0], item[1]))
    return rows[:limit]


def scan_freezes(max_boots: int = 8) -> list:
    out = run(["journalctl", "--list-boots", "--no-pager"], timeout=15)
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("IDX"):
            continue
        m = re.match(r"^(-?\d+)\s+([0-9a-f]{32})\s+(.+)$", line)
        if not m:
            continue
        idx = int(m.group(1))
        rest = m.group(3)
        stamps = re.findall(r"\w{3} \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{2,4}", rest)
        if len(stamps) >= 2:
            first, last = stamps[0], stamps[1]
        elif len(stamps) == 1:
            first = last = stamps[0]
        else:
            chunks = re.split(r"\s{2,}", rest)
            first = chunks[0] if chunks else rest
            last = chunks[-1] if len(chunks) > 1 else first
        rows.append({"idx": idx, "id": m.group(2), "first": first, "last": last})
    rows = rows[-max_boots:]

    result = []
    for row in rows:
        idx = row["idx"]
        clean = None
        tail = ""
        if idx != 0:
            tail = run(["journalctl", "-b", str(idx), "-n", "25", "--no-pager", "-o", "cat"], timeout=12)
            markers = (
                "systemd-shutdown", "Reached target Power-Off", "Reached target Reboot",
                "Reached target Shutdown", "Journal stopped", "Shutting down.",
            )
            clean = any(mk in tail for mk in markers)
        lines = [ln for ln in tail.splitlines() if ln.strip()]
        result.append({
            "idx": idx,
            "first": row["first"],
            "last": row["last"],
            "clean": clean,
            "last_line": lines[-1][:160] if lines else "",
            "current": idx == 0,
        })
    result.reverse()
    return result


def load_services() -> list:
    out = run(
        ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"],
        timeout=15,
    )
    units = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        unit, load, active, sub = parts[0], parts[1], parts[2], parts[3]
        desc = parts[4] if len(parts) > 4 else ""
        units.append({"unit": unit, "load": load, "active": active, "sub": sub, "desc": desc})
    units.sort(key=lambda u: (u["active"] != "failed", u["active"] != "active", u["unit"]))
    return units


# ---------------------------------------------------------------------------
# cleanup engine
# ---------------------------------------------------------------------------

def _du(paths, timeout: float = 90.0) -> int:
    paths = [p for p in paths if os.path.exists(p)]
    if not paths:
        return 0
    total = 0
    for i in range(0, len(paths), 40):
        chunk = paths[i:i + 40]
        out = run(["du", "-sbcx", "--"] + chunk, timeout=timeout)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        if lines:
            try:
                total += int(lines[-1].split()[0])
            except (ValueError, IndexError):
                pass
    return total


def _find_dirs(root: str, arg: str) -> list:
    if not os.path.isdir(root):
        return []
    out = run(["find", root, "-type", "d", arg, "-prune", "-print"], timeout=45)
    return [ln for ln in out.splitlines() if ln.strip()]


def rust_debug_dirs() -> list:
    return _find_target_debug()


def _find_target_debug() -> list:
    out = run(["find", os.path.join(HOME, "Projects"), "-type", "d", "-path", "*/target/debug", "-prune", "-print"], timeout=45)
    return [ln for ln in out.splitlines() if ln.strip()]


def rust_target_dirs() -> list:
    out = run(["find", os.path.join(HOME, "Projects"), "-type", "d", "-name", "target", "-prune", "-print"], timeout=45)
    return [ln for ln in out.splitlines() if ln.strip()]


def installer_files() -> list:
    patterns = ("*.deb", "*.rpm", "*.AppImage", "*.flatpak", "*.snap", "*.iso", "*.tar.gz", "*.tar.xz", "*.zip")
    found = set()
    for pat in patterns:
        for path in glob.glob(os.path.join(HOME, "Downloads", "**", pat), recursive=True):
            if os.path.isfile(path):
                found.add(path)
    return sorted(found)


def _newest_mtime(path: str) -> float:
    newest = os.lstat(path).st_mtime
    if os.path.isdir(path) and not os.path.islink(path):
        for root, dirs, files in os.walk(path):
            for name in dirs + files:
                try:
                    newest = max(newest, os.lstat(os.path.join(root, name)).st_mtime)
                except OSError:
                    pass
    return newest


def _tmp_paths(root: str = "/tmp", min_age: float = 86400.0):
    """Own /tmp entries with nothing modified for a day."""
    blocked = {
        ".X11-unix", ".ICE-unix", ".font-unix", ".Test-unix", ".XIM-unix",
        ".X11-pipe", ".esd-0",
    }
    out = []
    for path in glob.glob(os.path.join(root, "*")):
        name = os.path.basename(path)
        if name in blocked or name.startswith(("systemd-", "snap-private-tmp", "pulse-", ".mount_")):
            continue
        try:
            if os.lstat(path).st_uid != os.getuid() or os.path.ismount(path):
                continue
            if time.time() - _newest_mtime(path) < min_age:
                continue
        except OSError:
            continue
        out.append(path)
    return sorted(out)


def big_files(min_mb: int = 500, limit: int = 40) -> list:
    out = run(
        ["find", HOME, "-xdev", "-type", "f", "-size", f"+{min_mb}M", "-printf", "%s\t%p\n"],
        timeout=90,
    )
    rows = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        size, path = line.split("\t", 1)
        try:
            rows.append((int(size), path))
        except ValueError:
            pass
    rows.sort(reverse=True)
    return [{"size": s, "path": p} for s, p in rows[:limit]]


def cleanup_categories() -> list:
    """Build cleanup categories with real sizes. Slow (du over several GB)."""
    cats = []

    def add(cid, name, risk, paths=None, cmd=None, root=False, note="", noauto=False):
        paths = paths or []
        size = _du(paths) if paths else 0
        cats.append({
            "id": cid, "name": name, "risk": risk, "paths": paths,
            "cmd": cmd, "root": root, "note": note, "size": size,
            "noauto": noauto, "count": len(paths),
        })

    cache_skip = {"codex-runtimes", "uv", "pip", "thumbnails", "tracker3", "gnome-software"}
    cache_paths = [p for p in glob.glob(os.path.join(HOME, ".cache", "*"))
                   if os.path.basename(p) not in cache_skip]
    add("cache", "App caches (~/.cache)", "safe", cache_paths,
        note="Chrome/zen/tracker/updater caches; regenerated automatically")

    add("npm", "npm cache", "safe",
        [os.path.join(HOME, ".npm", "_cacache"), os.path.join(HOME, ".npm", "_npx")])
    add("gradle", "Gradle caches", "safe", [
        os.path.join(HOME, ".gradle", "caches"),
        os.path.join(HOME, ".gradle", "daemon"),
        os.path.join(HOME, ".gradle", "kotlin-profile"),
    ])
    add("cargo", "Cargo registry/git cache", "safe", [
        os.path.join(HOME, ".cargo", "registry"),
        os.path.join(HOME, ".cargo", "git"),
    ])
    add("uv", "uv/pip cache", "safe", [
        os.path.join(HOME, ".cache", "uv"),
        os.path.join(HOME, ".cache", "pip"),
    ])
    add("thumb", "Thumbnail cache", "safe", [os.path.join(HOME, ".cache", "thumbnails")])
    add("trash", "Trash", "safe", [
        os.path.join(HOME, ".local", "share", "Trash", "files"),
        os.path.join(HOME, ".local", "share", "Trash", "info"),
    ])
    add("claude", "Claude app caches", "safe", [
        os.path.join(HOME, ".config", "Claude", "Cache"),
        os.path.join(HOME, ".config", "Claude", "Code Cache"),
        os.path.join(HOME, ".config", "Claude", "GPUPersistentCache"),
        os.path.join(HOME, ".claude-server-commander", "puppeteer-cache"),
        os.path.join(HOME, ".agent-reach", "cache"),
    ])
    add("crash", "Crash dumps (/var/crash)", "safe",
        glob.glob("/var/crash/*.crash"), cmd="rm -f /var/crash/*.crash", root=True)

    add("journal", "Journal (vacuum to 100M)", "safe", [
        "/var/log/journal"],
        cmd="journalctl --vacuum-size=100M", root=True,
        note="Keeps last 100 MB of logs")
    add("aptcache", "APT package cache", "safe", ["/var/cache/apt/archives"],
        cmd="apt clean", root=True)
    add("tmp", "Temporary files older than 1 day", "medium", _tmp_paths(),
        note="Only your own files, untouched for 24 hours")
    add("snap", "Old snap revisions", "medium", ["/var/lib/snapd/snaps"],
        cmd="snap list --all | awk '/disabled/{print $1, $3}' | while read -r n r; do snap remove --revision=\"$r\" \"$n\"; done",
        root=True, note="Needs sudo password")
    add("flatpak", "Unused flatpak runtimes", "medium", ["/var/lib/flatpak/runtime"],
        cmd="flatpak uninstall --unused -y", root=True,
        note="Removes runtimes no app depends on")
    add("thumbnail2", "GNOME software cache", "safe", [
        os.path.join(HOME, ".cache", "gnome-software"),
    ])

    add("vscode", "Editor caches (VS Code, Cursor)", "safe", [
        os.path.join(HOME, ".config", app, sub)
        for app in ("Code", "Cursor") for sub in ("Cache", "CachedData", "Code Cache", "logs")])
    add("chatgpt", "ChatGPT/Codex app caches", "safe", [
        os.path.join(HOME, ".config", "Codex", sub) for sub in ("Cache", "Code Cache", "GPUCache")])
    add("rustdebug", "Rust target/debug builds", "medium", _find_target_debug(),
        note="Rebuildable with cargo build; keeps release")
    add("rusttarget", "Rust release target dirs", "high", rust_target_dirs(),
        note="Full rebuild needed after deletion")
    add("installers", "Downloaded installers", "low", installer_files(),
        note=".deb/.rpm/AppImage/tar packages in ~/Downloads")

    big = big_files()
    add("bigfiles", "Files > 500 MB in home", "high", [b["path"] for b in big],
        note="Review before deleting", noauto=True)

    cats.sort(key=lambda c: (c["size"], c["name"]), reverse=True)
    return cats


def safe_path(path: str) -> bool:
    try:
        real = os.path.realpath(path)
    except OSError:
        return False
    allowed = [
        os.path.realpath(HOME),
        "/tmp",
        "/var/crash",
        "/var/log/journal",
        "/var/cache/apt/archives",
        "/var/lib/flatpak",
        "/var/lib/snapd",
    ]
    deny = {"/", "/home", "/var", "/tmp", "/usr", "/etc", os.path.realpath(HOME)}
    if real in deny:
        return False
    return any(real == a or real.startswith(a + os.sep) for a in allowed)


def delete_paths(paths) -> tuple:
    """Delete files/dirs. Returns (deleted_count, errors)."""
    deleted = 0
    errors = []
    for path in paths:
        if not path or not os.path.exists(path):
            continue
        if not safe_path(path):
            errors.append(f"refused: {path}")
            continue
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.unlink(path)
            deleted += 1
        except OSError as exc:
            errors.append(f"{path}: {exc}")
    return deleted, errors


# ---------------------------------------------------------------------------
# health checks
# ---------------------------------------------------------------------------

def health_checks(sample: dict, procs: list, freezes: list | None = None) -> list:
    checks = []
    mem = sample["mem"]
    swap = sample["swap"]
    disk = next((d for d in sample["disks"] if d["mount"] == "/"), None)
    temps = sample.get("temps", {})
    psi_mem = sample["psi"].get("memory", {}).get("full", {}).get("avg10", 0.0)

    def add(name, level, detail):
        checks.append({"name": name, "level": level, "detail": detail})

    avail = mem["available"]
    add("RAM available", "ok" if avail > 2 * 1024**3 else ("warn" if avail > 1024**3 else "crit"),
        human(avail) + " free")

    swap_pct = swap["pct"] if swap["total"] else 0
    add("Swap pressure", "ok" if swap_pct < 50 else ("warn" if swap_pct < 80 else "crit"),
        f"{swap_pct:.0f}% of {human(swap['total'])}")

    if disk:
        add("Disk /", "ok" if disk["pct"] < 80 else ("warn" if disk["pct"] < 90 else "crit"),
            f"{disk['pct']:.0f}% used, {human(disk['free'])} free")

    cpu_t = temps.get("cpu")
    if cpu_t is not None:
        add("CPU temperature", "ok" if cpu_t < 75 else ("warn" if cpu_t < 85 else "crit"),
            f"{cpu_t:.0f} °C")

    load1 = sample["load"][0]
    ncpu = max(1, sample["nproc"])
    ratio = load1 / ncpu
    add("Load average", "ok" if ratio < 0.7 else ("warn" if ratio < 1.0 else "crit"),
        f"{load1:.2f} on {ncpu} threads")

    if disk:
        inodes = disk.get("inodes_pct", 0.0)
        add("Disk inodes /", "ok" if inodes < 85 else ("warn" if inodes < 95 else "crit"),
            f"{inodes:.0f}% used")

    add("Memory stall (PSI)", "ok" if psi_mem < 5 else ("warn" if psi_mem < 20 else "crit"),
        f"{psi_mem:.1f}%")

    zram = bool(glob.glob("/dev/zram*"))
    add("zram swap", "ok" if zram else "warn", "present" if zram else "not installed")

    swappiness = read("/proc/sys/vm/swappiness").strip()
    try:
        sw = int(swappiness)
    except ValueError:
        sw = 60
    add("vm.swappiness", "ok" if sw <= 20 else "warn", str(sw))

    swap_total = swap["total"]
    add("Swap size", "ok" if swap_total >= 3.5 * 1024**3 else "warn",
        human(swap_total) if swap_total else "none")

    oomd = run(["systemctl", "is-active", "systemd-oomd"], timeout=3).strip()
    add("systemd-oomd", "ok" if oomd == "active" else "warn", oomd or "unknown")

    gradle_mem = sum(p["rss"] for p in procs if "GradleDaemon" in p["cmd"])
    add("Gradle daemons", "ok" if gradle_mem < 1.5 * 1024**3 else "warn", human(gradle_mem))

    if freezes is not None:
        bad = [f for f in freezes if f.get("clean") is False]
        add("Unclean shutdowns", "ok" if not bad else "warn",
            f"{len(bad)} freeze/crash boot(s)" if bad else "none detected")

    return checks


def recommendations(sample: dict) -> list:
    recs = []
    disks = sample.get("disks", [])
    root = next((d for d in disks if d["mount"] == "/"), None)
    if root and root["pct"] >= 85:
        recs.append("Disk above 85% — run the Cleanup tab (safe categories first).")
    if not glob.glob("/dev/zram*"):
        recs.append("Install zram: sudo apt install systemd-zram-generator  (8 GB compressed swap).")
    if read("/proc/sys/vm/swappiness").strip() not in ("", "10"):
        recs.append("Lower swappiness: sudo sysctl vm.swappiness=10 (persist in /etc/sysctl.d).")
    if sample["swap"]["total"] and sample["swap"]["pct"] > 70:
        recs.append("Swap is >70% full — close unused Electron apps or enlarge swap.")
    io_stall = sample.get("psi", {}).get("io", {}).get("full", {}).get("avg10", 0.0)
    if io_stall > 20:
        recs.append("High I/O stall pressure — a build or backup is hammering the disk.")
    gradle = [p for p in sample["procs"] if "GradleDaemon" in p["cmd"]]
    if gradle and sum(p["rss"] for p in gradle) > 1.5 * 1024**3:
        recs.append("Idle Gradle daemon holds >1.5 GB: run ./gradlew --stop after builds.")
    return recs


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def build_report(sample: dict, procs: list, cleanup=None, freezes=None, journal=None) -> str:
    t = time.strftime("%Y-%m-%d %H:%M:%S")
    mem = sample["mem"]
    swap = sample["swap"]
    lines = []
    add = lines.append

    add(f"# System report — {sample['host']}")
    add("")
    add(f"Generated: {t}")
    add(f"Kernel: {sample['kernel']}  ·  Uptime: {fmt_uptime(sample['uptime'])}")
    add(f"Load: {sample['load'][0]:.2f} / {sample['load'][1]:.2f} / {sample['load'][2]:.2f}  ·  CPUs: {sample['nproc']}")
    add("")
    add("## Usage")
    add("")
    add(f"- CPU: {sample['cpu']:.1f}%")
    add(f"- RAM: {human(mem['used'])} / {human(mem['total'])} ({percent(mem['used'], mem['total']):.0f}%), "
        f"available {human(mem['available'])}")
    add(f"- Swap: {human(swap['used'])} / {human(swap['total'])} ({swap['pct']:.0f}%)")
    temps = sample.get("temps", {})
    if temps.get("cpu") is not None:
        add(f"- CPU temp: {temps['cpu']:.0f} °C")
    if temps.get("nvme") is not None:
        add(f"- NVMe temp: {temps['nvme']:.0f} °C")
    gpu = sample.get("gpu", {})
    if gpu.get("ok"):
        add(f"- GPU: {gpu['name']} {gpu.get('util') or 0:.0f}% util, "
            f"{human(gpu.get('mem_used', 0))}/{human(gpu.get('mem_total', 0))} VRAM, "
            f"{gpu.get('temp') or 0:.0f} °C")
    add("")
    add("## Disks")
    add("")
    add("| Mount | Used | Total | Free | Use% |")
    add("|---|---|---:|---:|---:|")
    for d in sample["disks"]:
        add(f"| `{d['mount']}` | {human(d['used'])} | {human(d['total'])} | "
            f"{human(d['free'])} | {d['pct']:.0f}% |")
    add("")
    add("## Pressure (PSI)")
    add("")
    for name in ("cpu", "io", "memory"):
        some = sample["psi"].get(name, {}).get("some", {}).get("avg10", 0)
        full = sample["psi"].get(name, {}).get("full", {}).get("avg10", 0)
        add(f"- {name}: some {some:.2f}% · full {full:.2f}%")
    add("")
    add("## Top processes (memory)")
    add("")
    add("| PID | User | CPU% | Mem% | RSS | Command |")
    add("|---:|---|---:|---:|---:|---|")
    for p in sorted(procs, key=lambda x: x["rss"], reverse=True)[:15]:
        add(f"| {p['pid']} | {p['user']} | {p['cpu']:.1f} | {p['mem']:.1f} | "
            f"{human(p['rss'])} | `{p['cmd'][:90]}` |")
    add("")

    if cleanup:
        total = sum(c["size"] for c in cleanup)
        add("## Cleanup candidates")
        add("")
        add(f"Total reclaimable: **{human(total)}**")
        add("")
        add("| Category | Size | Risk | Files |")
        add("|---|---:|---|---:|")
        for c in cleanup:
            add(f"| {c['name']} | {human(c['size'])} | {c['risk']} | {c.get('count', 0)} |")
        add("")

    if freezes:
        add("## Boot history")
        add("")
        add("| Boot | Started | Last log | Clean shutdown |")
        add("|---:|---|---|---|")
        for f in freezes:
            status = "current" if f["current"] else ("yes" if f["clean"] else "**NO**")
            add(f"| {f['idx']} | {f['first']} | {f['last']} | {status} |")
        add("")

    if journal:
        add("## Recent warnings/errors")
        add("")
        add("```")
        groups = []
        for line in journal[-40:]:
            key = _journal_key(line)
            if groups and groups[-1][1] == key:
                groups[-1][2] += 1
            else:
                groups.append([line, key, 1])
        for line, _key, count in groups:
            add(line if count == 1 else f"{line}   [repeated {count}×]")
        add("```")
        add("")
        reps = journal_repeats(journal)
        if reps:
            add("### Most repeated messages")
            add("")
            for count, text in reps:
                add(f"- **{count}×** `{text[:120]}`")
            add("")

    checks = health_checks(sample, procs, freezes)
    add("## Health checks")
    add("")
    for c in checks:
        mark = {"ok": "PASS", "warn": "WARN", "crit": "FAIL"}.get(c["level"], "?")
        add(f"- [{mark}] {c['name']}: {c['detail']}")
    add("")
    recs = recommendations(sample)
    if recs:
        add("## Recommendations")
        add("")
        for r in recs:
            add(f"- {r}")
        add("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI demo
# ---------------------------------------------------------------------------

def main():
    import argparse

    parser = argparse.ArgumentParser(description="sysmon core / report")
    parser.add_argument("--json", action="store_true", help="print JSON snapshot")
    parser.add_argument("--report", action="store_true", help="print markdown report")
    parser.add_argument("--check", action="store_true", help="verify collectors")
    args = parser.parse_args()

    if args.check:
        sampler = Sampler()
        time.sleep(0.3)
        sample = sampler.collect()
        for name in ("cpu", "mem", "swap", "psi", "disks", "temps", "gpu", "procs"):
            print(f"{name:8} ok")
        print(f"CPUs {len(sample['cores'])}, procs {len(sample['procs'])}, "
              f"disks {len(sample['disks'])}, temps {bool(sample['temps'].get('cpu'))}, "
              f"gpu {sample['gpu'].get('ok')}")
        print("journal lines:", len(load_journal(50)))
        print("services:", len(load_services()))
        print("freezes:", len(scan_freezes()))
        return

    if args.json:
        sampler = Sampler()
        time.sleep(0.3)
        sample = sampler.collect()
        sample["procs"] = sample["procs"][:30]
        print(json.dumps(sample, indent=2))
        return

    if args.report:
        sampler = Sampler()
        time.sleep(0.4)
        sample = sampler.collect()
        print(build_report(
            sample, sample["procs"], cleanup_categories(),
            scan_freezes(), load_journal(200),
        ))
        return

    parser.print_help()


if __name__ == "__main__":
    main()
