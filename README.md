# sysmon — system monitor & cleaner TUI

A full-featured terminal dashboard for Linux: live CPU/memory/GPU/temperature
monitoring, process management, disk analysis, journal logs, systemd services,
freeze diagnostics, health checks — plus a safe, size-aware cleanup engine.

Pure Python standard library (curses). No daemons, no telemetry, no network.

```
┌─ CPU  16 cores ────────────────────────────────┐┌─ SYSTEM ─────────────────┐
│ TOTAL  12.4%  ████░░░░░░░░░░░░░░░░   ▃▅▂▇▃▁    ││ MTR-PC                   │
│ C0    22.1%█████░░░░░░░░░  C1  3.0%█░░░░░░░░░ ││ Kernel  7.0.0-44-generic │
│ ...                                            ││ Load    0.42 0.38 0.31   │
└────────────────────────────────────────────────┘└──────────────────────────┘
```

## Quick start

```bash
sysmon                     # if the launcher is installed (it is, ~/.local/bin/sysmon)
python3 ~/Desktop/sysmon/sysmon.py   # or run directly
python3 ~/Desktop/sysmon/sysmon.py --check   # verify collectors
```

Open it from the application menu: **sysmon** (desktop entry installed).
Minimum terminal size: 80×24; best at 120×40 or larger.

## Features

### 1. Dashboard
- Total and per-core CPU usage with colour bars and a 120-second sparkline
- RAM and swap usage, cached memory, PSI memory/I/O stall pressure
- Network throughput, disk read/write throughput, load average, process count
- GPU: utilisation, VRAM, temperature, power draw/limit, fan, SM clock, driver
- Temperatures: CPU package, hottest core, NVMe, all other sensors
- Filesystem usage bars, hostname/kernel/uptime/CPU frequency & governor
- Top processes by CPU

### 2. Processes
- Live process list with PID, user, state, CPU%, MEM%, RSS and full command
- Sort by CPU / memory / PID / name (ascending or descending)
- Text filter across command, user and name
- Detail dialog: exe, cwd, threads, parent, VM size/peak, command line
- `SIGTERM` / `SIGKILL` with confirmation; retries with `sudo` when permission is denied
- Mouse: click to select, double-click for details

### 3. Disks
- All real filesystems: device, type, used/total/free, use %, inode usage
- One-key scan of the home directory for the largest directories and files
- Scrollable two-column results

### 4. Cleanup
Size-aware cleanup categories, built live (no stale hardcoded numbers):

| Category | Risk | Action |
|---|---|---|
| App caches (`~/.cache`, excludes tracker3) | safe | delete |
| npm, Gradle, Cargo, uv/pip caches | safe | delete |
| Thumbnail cache, Trash, Claude caches | safe | delete |
| Crash dumps | safe | `sudo rm` |
| Journal → 100 MB | safe | `sudo journalctl --vacuum-size=100M` |
| APT package cache | safe | `sudo apt clean` |
| GNOME software cache | safe | delete |
| Own `/tmp` files older than 1 day | medium | delete |
| Old snap revisions | medium | `sudo snap remove --revision` |
| Unused flatpak runtimes | medium | `sudo flatpak uninstall --unused` |
| Rust `target/debug` | medium | delete, release builds kept |
| Rust `target` (release) | high | delete, full rebuild needed |
| Downloaded installers | low | delete |
| Files > 500 MB in home | high | report-only (`*noauto`) |

- Multi-select with space; `a` selects every **safe** category; `n` clears
- Full confirmation dialog listing what will be deleted
- User files are deleted in a background thread; sizes are re-scanned afterwards
- Root actions drop out of curses, run `sudo` in your terminal, then return
- Safety guard refuses to delete `/`, `/home`, `$HOME`, `/usr`, `/etc`, etc.;
  every path must live under the home directory, `/tmp`, `/var/crash`,
  `/var/log/journal`, `/var/cache/apt/archives`, `/var/lib/flatpak` or `/var/lib/snapd`
- `~/.cache/tracker3` is deliberately **not** touched: deleting the live
  LocalSearch database breaks indexing until the service is restarted.
- Files > 500 MB are report-only on purpose — review and remove them manually.

### 5. Logs
- `journalctl` warnings and above (priority ≤ 4), newest at the bottom
- Filters: `all`, `errors`, `oom`, `lockup`, `gpu`, `disk`, `temp`
- Free-text search; colour highlighting for errors/warnings
- Reload on demand; `G` jumps to the newest line

### 6. Services
- All systemd services, failed units first
- Filter by unit/description
- Start (`u`), stop (`x`), restart (`t`) via `sudo systemctl`
- Reload with `r`

### 7. Health
- Checks with PASS/WARN/FAIL: available RAM, swap pressure, disk use %, inode
  use %, CPU temperature, load average, memory PSI, zram presence,
  `vm.swappiness`, swap size, `systemd-oomd`, Gradle daemon memory, unclean
  shutdowns
- Boot history with freeze detection: a boot whose journal ends without a
  shutdown sequence is flagged **UNCLEAN**
- Log-noise analysis: groups repeated journal messages (timestamps/PIDs
  stripped) so runaway services are obvious
- Recommendations for the issues found

### 9. Boost (free RAM)
- Move swap back into RAM (refused when it would not fit)
- Install zram compressed swap, set swappiness to 10, drop file caches
- Close an application with all its processes, listed by real (PSS) memory use;
  the desktop, your terminal and sysmon's parents are never listed
- `w` on any tab cycles the power profile
- Processes tab: `z` pause, `c` resume, `n`/`N` lower/raise priority
- Cleanup tab: `f` cleans every safe category after one confirmation

Tests: `python3 -m unittest discover -s tests`

### Background guard
`sysmon --guard` runs without a window, checking every 5 seconds:
- notifies on sustained high RAM, CPU temperature or disk use (at most every 10 min each)
- low-memory notifications offer a button to close the biggest app; nothing is closed without a click
- switches to power-saver while the CPU is hot, then restores your mode (Settings → Guard auto-cooling)

Thresholds come from Settings (press `s` to save them).

```bash
cp ~/Desktop/sysmon/sysmon-guard.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now sysmon-guard
systemctl --user disable --now sysmon-guard   # to turn it off
```

### 8. Settings
- Refresh interval (0.5–10 s)
- Alert thresholds: CPU %, RAM %, swap %, disk %, temperature °C
- History logging on/off and interval
- Colour mode on/off
- Saved to `~/.config/sysmon/config.json` with `s`

## Keybindings

Global:

| Key | Action |
|---|---|
| `q` | quit |
| `?` | help overlay |
| `Tab` / `Shift+Tab` | next / previous tab |
| `1`–`9` | jump to tab |
| `w` | cycle power profile |
| `p` | pause / resume sampling |
| `+` / `-` | change refresh interval |
| `e` | export Markdown report to `~/sysmon-report-*.md` |
| mouse | click tabs and rows; wheel scrolls lists |

Tab-specific:

| Tab | Keys |
|---|---|
| Dashboard | `r` refresh |
| Processes | `↑↓`/`PgUp`/`PgDn`/`Home`/`End`; `s` sort; `R` reverse; `/` filter; `Esc` clear; `i`/`Enter` details; `k` SIGTERM; `K` SIGKILL |
| Disks | `s` or `r` scan; `↑↓`/wheel scroll |
| Cleanup | `space` toggle; `a` all safe; `n` none; `c` clean; `i` info; `s` rescan; click toggles |
| Logs | `↑↓`; `PgUp`/`PgDn`; `Home` oldest; `G`/`End` newest; `f` filter; `/` search; `Esc` clear; `r` reload |
| Services | `↑↓`; `PgUp`/`PgDn`; `/` filter; `Esc` clear; `u` start; `x` stop; `t` restart; `r` reload |
| Health | `↑↓`; `PgUp`/`PgDn`; `s` rescan boot history; `r` refresh |
| Settings | `↑↓` field; `←→` adjust; `Enter` edit/toggle; `s` save |

## Command line

```bash
sysmon [--interval SECONDS] [--no-history]
sysmon --report        # Markdown report to stdout
sysmon --json          # JSON snapshot to stdout
sysmon --check         # verify every collector
sysmon --version
```

Examples:

```bash
sysmon --interval 0.5
sysmon --json > snapshot.json
sysmon --report > report.md
sysmon --check && echo "all collectors OK"
```

## Data sources

`/proc` (stat, meminfo, pressure, net/dev, diskstats, mounts, pid), `/sys`
(hwmon, cpufreq), `sensors -j` (lm-sensors), `nvidia-smi`, `journalctl`,
`systemctl`, `du`, `find`, `snap`, `flatpak`. Everything runs locally as your
user; `sudo` is only used for actions you explicitly confirm.

## Files

| Path | Purpose |
|---|---|
| `~/.config/sysmon/config.json` | settings |
| `~/.local/share/sysmon/history.csv` | CSV history: timestamp, CPU%, RAM%, swap%, disk%, GPU%, CPU °C |
| `~/sysmon-report-<timestamp>.md` | exported reports |
| `~/.local/bin/sysmon` | launcher |
| `~/.local/share/applications/sysmon.desktop` | menu entry |

History is appended at most once per configured interval (default 60 s) while
the app is running. Disable it in Settings or with `--no-history`.

## Configuration example

```json
{
  "interval": 1.0,
  "thr_cpu": 90,
  "thr_mem": 90,
  "thr_swap": 80,
  "thr_disk": 90,
  "thr_temp": 85,
  "history": true,
  "history_interval": 60,
  "color": true
}
```

## Notes & troubleshooting

- **Unicode boxes look wrong** — use a UTF-8 locale (`LANG=*.UTF-8`) and a font
  with box-drawing characters. Without 256 colours the app falls back to the
  8-colour palette; `color: false` disables colour entirely.
- **`sensors` or `nvidia-smi` missing** — the app still runs; those panels show
  “unavailable”.
- **sudo actions** — curses is suspended, the command runs in your terminal,
  then you press Enter to return. Actions cancelled at the password prompt are
  harmless.
- **Freeze detection** — compares each boot’s last journal line with known
  shutdown markers. An unclean end is reported; inspect the Logs tab with the
  `lockup`/`oom` filters and check `journalctl -b -1`.
- **Cleanup is permanent** — review the selection and confirmation dialog.
  Categories marked *noauto* cannot be mass-deleted.
- **Root-owned/other-user files** are skipped with an error count if deletion
  is not permitted; root categories use `sudo`.
- **Terminal too small** — the app asks for at least 80×24; resize or zoom out.

## Uninstall

```bash
rm -f ~/.local/bin/sysmon ~/.local/share/applications/sysmon.desktop
rm -rf ~/Desktop/sysmon ~/.config/sysmon ~/.local/share/sysmon
```

## Version

1.1.0 — Python 3.10+ (tested on Python 3.14), Linux only.
