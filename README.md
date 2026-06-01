# MK-logs

**Log File Analyzer — Linux & Windows.** Scans system logs for suspicious activity: authentication failures, privilege escalation, rootkit hints, malware indicators, network anomalies, service crashes, and more — then prints a severity-ranked summary and saves a report.

follow my github · **[@MK-ULTRA-project-monarch](https://github.com/MK-ULTRA-project-monarch)**

---

## What it does

MK-logs is a defensive (blue-team) triage tool. Point it at a machine you own or are authorized to inspect, and it pulls together the noisy, scattered log sources into one readable pass.

**Linux mode** reads the usual suspects — `auth.log`/`secure`, `syslog`/`messages`, kernel logs, UFW, Fail2Ban, cron, package history, rkhunter/chkrootkit — plus `journald` (last 24h), recent logins via `last`/`lastb`, and any log files modified in the last day.

**Windows mode** reads the System, Security, Application, PowerShell, and Scheduled-Task event logs (via `wevtutil`, with a `python-evtx` fallback) and PowerShell console history. It flags critical Event IDs such as 4625 (failed logon), 4720 (account created), 7045 (new service), and 1102 (audit log cleared).

Every line is matched against detection patterns grouped into categories: `auth_fail`, `priv_escalation`, `rootkit_hint`, `network_sus`, `malware_hint`, `cron_sus`, `service_crash`, `disk_warn`, `ssh_sus`, and `windows_events`. Findings roll up into a **CRITICAL / WARNINGS** summary at the end.

## Screenshots

Running on Kali Linux:

![Startup banner and the beginning of a Linux scan](screenshots/Github-mk-logs.png)

Journald analysis — flagged privilege escalation (`sudo` activity), rootkit hints (kernel module loads), and network-suspicious entries:

![Journald findings](screenshots/Github-mk-logs3.png)

Package history scan — `nmap` flagged under NETWORK SUS and `netcat` under MALWARE HINT:

![Package-based findings](screenshots/Github-mk-logs2.png)

## Requirements

- Python 3.6+
- No third-party packages required for normal use
- Optional: `python-evtx` (`pip install python-evtx`) to parse Windows `.evtx` files on Linux

## Installation

```bash
git clone https://github.com/MK-ULTRA-project-monarch/mk-logs.git
cd mk-logs
```

That's it — it's a single script with no build step.

## Usage

Run with no arguments for the interactive menu:

```bash
python3 mk-log.py        # Linux/macOS
python mk-log.py         # Windows
```

Or skip the menu with flags:

```bash
python3 mk-log.py --linux              # scan all Linux logs
python3 mk-log.py --windows            # scan Windows event logs
python3 mk-log.py --file /path/to/log  # analyze a single file
python3 mk-log.py --quick              # full Linux scan, no pause (scripting)
```

## Notes

- **Permissions:** most system logs need elevated rights. On Linux, run with `sudo`. On Windows, open the terminal as Administrator to read the event logs.
- **Reports** are written to `/tmp/mk-logs-<timestamp>.txt` after each run.
- **Colors on Windows:** modern Windows Terminal renders the ANSI colors fine; very old `cmd.exe` may show raw escape codes.

## Disclaimer

This tool is for inspecting systems you own or have explicit authorization to analyze. It reads logs only — it does not modify the system. Use responsibly.

## License

Released under the MIT License — see [LICENSE](LICENSE).
