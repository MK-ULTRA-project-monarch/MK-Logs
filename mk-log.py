#!/usr/bin/env python3
# ================================================================
#
#   MK-ULTRA · MK-logs
#   Log File Analyzer — Linux & Windows modes
#   Detects suspicious activity, auth failures, errors,
#   privilege escalation, and more.
#
# ================================================================
# Usage:
#   python3 mk-logs.py              # auto-detect OS, interactive menu
#   python3 mk-logs.py --linux      # force Linux mode
#   python3 mk-logs.py --windows    # force Windows mode
#   python3 mk-logs.py --file /path/to/logfile  # analyze a single file
#   python3 mk-logs.py --quick      # run all checks, no menu
# ================================================================

import os, sys, re, argparse, platform, subprocess
from datetime import datetime, timedelta
from pathlib import Path

# ── ANSI colours ─────────────────────────────────────────────
R   = "\033[0;31m"
Y   = "\033[1;33m"
G   = "\033[0;32m"
C   = "\033[0;36m"
W   = "\033[1;37m"
DIM = "\033[2m"
BLD = "\033[1m"
RST = "\033[0m"

def clear():    os.system("clear" if os.name != "nt" else "cls")
def pause():    input(f"\n{Y}  [Press ENTER to continue]{RST}")
def head(t):    print(f"\n{BLD}{C}══ {t} ══{RST}")
def ok(m):      print(f"  {G}[✔]{RST} {m}")
def warn(m):    print(f"  {Y}[!]{RST} {m}")
def bad(m):     print(f"  {R}[✘]{RST} {m}")
def info(m):    print(f"  {C}[*]{RST} {m}")
def dim(m):     print(f"  {DIM}{m}{RST}")

BANNER = f"""
{DIM}{'═'*56}{RST}
{BLD}{W}
         ███╗   ███╗██╗  ██╗      ██╗      ██████╗  ██████╗ ███████╗
         ████╗ ████║██║ ██╔╝      ██║     ██╔═══██╗██╔════╝ ██╔════╝
         ██╔████╔██║█████╔╝ █████╗██║     ██║   ██║██║  ███╗███████╗
         ██║╚██╔╝██║██╔═██╗ ╚════╝██║     ██║   ██║██║   ██║╚════██║
         ██║ ╚═╝ ██║██║  ██╗      ███████╗╚██████╔╝╚██████╔╝███████║
         ╚═╝     ╚═╝╚═╝  ╚═╝      ╚══════╝ ╚═════╝  ╚═════╝ ╚══════╝
{RST}{DIM}
              Log File Analyzer · Linux & Windows
              Suspicious activity · Auth failures · Errors
{RST}{DIM}
              follow my github · {RST}{C}@MK-ULTRA-project-monarch{RST}
{DIM}{'═'*56}{RST}"""

# ── how far back to look ─────────────────────────────────────
LOOKBACK_HOURS = 24
PREVIEW_LINES  = 20   # head lines shown per file

# ── suspicious patterns ──────────────────────────────────────
PATTERNS = {
    "auth_fail":      (R, re.compile(
        r"Failed password|authentication failure|FAILED LOGIN|"
        r"Invalid user|illegal user|Too many authentication|"
        r"pam_unix.*auth.*failure|Access denied", re.I)),
    "priv_escalation":(Y, re.compile(
        r"sudo.*COMMAND|su\[|useradd|usermod|passwd.*changed|"
        r"chpasswd|visudo|wheel|sudoers", re.I)),
    "rootkit_hint":   (R, re.compile(
        r"rootkit|rkhunter|chkrootkit|INFECTED|suspicious|"
        r"hidden process|kernel module|LD_PRELOAD", re.I)),
    "network_sus":    (Y, re.compile(
        r"port scan|nmap|SYN flood|connection refused|"
        r"DPT=4444|DPT=1337|DPT=31337|DPT=6666|DPT=9001|"
        r"REJECT|DROP.*DPT", re.I)),
    "malware_hint":   (R, re.compile(
        r"reverse shell|netcat|/dev/tcp|/dev/udp|wget.*\.sh|"
        r"curl.*\|.*bash|chmod.*777|base64.*decode|"
        r"python.*-c.*import|perl.*-e|ruby.*-e", re.I)),
    "cron_sus":       (Y, re.compile(
        r"cron.*CMD|crontab.*modified|at\.allow|at\.deny|"
        r"anacron", re.I)),
    "service_crash":  (Y, re.compile(
        r"segfault|core dumped|killed process|OOM killer|"
        r"out of memory|oom_kill|service.*failed|systemd.*fail", re.I)),
    "disk_warn":      (Y, re.compile(
        r"No space left|disk full|I/O error|filesystem.*error|"
        r"read-only filesystem", re.I)),
    "ssh_sus":        (Y, re.compile(
        r"Accepted publickey|Accepted password|"
        r"Disconnected.*preauth|Connection closed by|"
        r"Bad protocol version|Did not receive ident", re.I)),
    "windows_events": (R, re.compile(
        r"EventID.*4625|EventID.*4720|EventID.*4732|"
        r"EventID.*4728|EventID.*7045|EventID.*1102|"
        r"EventID.*4698|EventID.*4697|EventID.*4719", re.I)),
}

# ── Linux log file map ───────────────────────────────────────
LINUX_LOGS = {
    "Auth / Login":       ["/var/log/auth.log", "/var/log/secure"],
    "System":             ["/var/log/syslog", "/var/log/messages"],
    "Kernel":             ["/var/log/kern.log", "/var/log/dmesg"],
    "Firewall (UFW)":     ["/var/log/ufw.log"],
    "Fail2Ban":           ["/var/log/fail2ban.log"],
    "Cron":               ["/var/log/cron.log", "/var/log/cron"],
    "DPKG/APT":           ["/var/log/dpkg.log", "/var/log/apt/history.log"],
    "Rootkit Hunter":     ["/var/log/rkhunter.log"],
    "chkrootkit":         ["/var/log/chkrootkit.log"],
    "Lastlog":            None,   # handled specially
    "Journald":           None,   # handled specially
}

# ── Windows log paths (if running on Windows or analyzing copied logs) ──
WINDOWS_LOGS = {
    "System Event Log":   [r"C:\Windows\System32\winevt\Logs\System.evtx"],
    "Security Event Log": [r"C:\Windows\System32\winevt\Logs\Security.evtx"],
    "Application Log":    [r"C:\Windows\System32\winevt\Logs\Application.evtx"],
    "PowerShell Log":     [
        r"C:\Windows\System32\winevt\Logs\Windows PowerShell.evtx",
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
    ],
    "Scheduled Tasks":    [r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-TaskScheduler%4Operational.evtx"],
}

# ── Critical Windows Event IDs to flag ───────────────────────
WIN_EVENT_IDS = {
    "4625": "Failed logon",
    "4720": "User account created",
    "4732": "User added to local group",
    "4728": "User added to global group",
    "7045": "New service installed",
    "1102": "Audit log cleared — suspicious",
    "4698": "Scheduled task created",
    "4697": "Service installed",
    "4719": "Audit policy changed",
    "4648": "Logon with explicit credentials",
    "4688": "New process created",
    "4670": "Permissions on object changed",
}

FINDINGS = []   # global findings collector

def add_finding(severity, category, source, line, lineno=None):
    FINDINGS.append({
        "severity": severity,
        "category": category,
        "source":   source,
        "line":     line.strip(),
        "lineno":   lineno,
    })

# ── read a text log file safely ──────────────────────────────
def read_log(path, max_bytes=5_000_000):
    p = Path(path)
    if not p.exists():
        return None, "not found"
    if not os.access(path, os.R_OK):
        return None, "permission denied (try sudo)"
    size = p.stat().st_size
    if size == 0:
        return None, "empty"
    try:
        with open(path, "r", errors="replace") as f:
            content = f.read(max_bytes)
        return content, None
    except Exception as e:
        return None, str(e)

# ── scan lines against all patterns ─────────────────────────
def scan_content(content, source):
    hits = {cat: [] for cat in PATTERNS}
    for i, line in enumerate(content.splitlines(), 1):
        for cat, (color, pat) in PATTERNS.items():
            if pat.search(line):
                hits[cat].append((i, line.strip()))
                add_finding(color, cat, source, line, i)
    return hits

# ── print scan results ───────────────────────────────────────
def print_hits(hits, source):
    total = sum(len(v) for v in hits.values())
    if total == 0:
        ok(f"No suspicious patterns found in {source}")
        return
    warn(f"{total} suspicious line(s) found in {source}")
    for cat, lines in hits.items():
        if not lines:
            continue
        color = PATTERNS[cat][0]
        print(f"\n    {color}{BLD}[{cat.replace('_',' ').upper()}]{RST}")
        for lineno, line in lines[:10]:   # cap at 10 per category
            print(f"      {DIM}L{lineno}:{RST} {line[:120]}")
        if len(lines) > 10:
            dim(f"      ... and {len(lines)-10} more")

# ── preview first N lines ────────────────────────────────────
def preview_file(path, n=PREVIEW_LINES):
    content, err = read_log(path)
    if err:
        warn(f"{path} — {err}")
        return
    lines = content.splitlines()
    info(f"First {min(n, len(lines))} lines of {path}:")
    for line in lines[:n]:
        dim(f"  {line}")

# ── journald check ───────────────────────────────────────────
def check_journald():
    head("JOURNALD (last 24h)")
    try:
        since = (datetime.now() - timedelta(hours=LOOKBACK_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
        result = subprocess.run(
            ["journalctl", "--since", since, "--no-pager", "-q"],
            capture_output=True, text=True, timeout=30
        )
        content = result.stdout
        if not content.strip():
            ok("No journal entries in last 24h")
            return
        lines = content.splitlines()
        info(f"{len(lines)} journal entries in last {LOOKBACK_HOURS}h")
        hits = scan_content(content, "journald")
        print_hits(hits, "journald")
        info(f"First {PREVIEW_LINES} journal lines:")
        for line in lines[:PREVIEW_LINES]:
            dim(f"  {line}")
    except FileNotFoundError:
        warn("journalctl not found")
    except subprocess.TimeoutExpired:
        warn("journald check timed out")

# ── lastlog / last ───────────────────────────────────────────
def check_lastlog():
    head("RECENT LOGINS")
    try:
        result = subprocess.run(["last", "-n", "20"], capture_output=True, text=True, timeout=10)
        if result.stdout:
            info("Last 20 logins:")
            for line in result.stdout.splitlines()[:20]:
                dim(f"  {line}")
            # flag root logins
            root_logins = [l for l in result.stdout.splitlines() if l.startswith("root")]
            if root_logins:
                bad("Root login(s) detected:")
                for l in root_logins:
                    warn(f"  {l}")
                    add_finding(R, "root_login", "last", l)
        # failed logins
        result2 = subprocess.run(["lastb", "-n", "20"], capture_output=True, text=True, timeout=10)
        if result2.stdout and result2.stdout.strip():
            bad("Failed login attempts (lastb):")
            for line in result2.stdout.splitlines()[:20]:
                if line.strip():
                    dim(f"  {line}")
                    add_finding(Y, "auth_fail", "lastb", line)
    except FileNotFoundError:
        warn("last/lastb not available")
    except subprocess.TimeoutExpired:
        warn("Login check timed out")

# ── linux mode ───────────────────────────────────────────────
def run_linux(single_file=None, quick=False):
    clear()
    print(BANNER)
    print(f"\n{BLD}{G}  [ LINUX MODE — looking back {LOOKBACK_HOURS}h ]{RST}\n")

    if single_file:
        head(f"FILE: {single_file}")
        preview_file(single_file)
        content, err = read_log(single_file)
        if content:
            hits = scan_content(content, single_file)
            print_hits(hits, single_file)
        print_summary()
        if not quick:
            pause()
        return

    # ── check each log category ──
    for category, paths in LINUX_LOGS.items():
        if paths is None:
            continue
        head(category)
        found_any = False
        for path in paths:
            content, err = read_log(path)
            if err:
                dim(f"  {path} — {err}")
                continue
            found_any = True
            lines = content.splitlines()
            info(f"{path}  ({len(lines)} lines, {os.path.getsize(path)//1024}KB)")
            # show first N lines
            info(f"Preview (first {PREVIEW_LINES} lines):")
            for line in lines[:PREVIEW_LINES]:
                dim(f"    {line}")
            # scan for suspicious patterns
            hits = scan_content(content, path)
            print_hits(hits, path)
        if not found_any:
            dim(f"  No readable logs found for: {category}")

    # journald and lastlog
    check_journald()
    check_lastlog()

    # ── recently modified log files ──
    head("RECENTLY MODIFIED LOG FILES (last 24h)")
    try:
        result = subprocess.run(
            ["find", "/var/log", "-mtime", "-1", "-type", "f"],
            capture_output=True, text=True, timeout=15
        )
        if result.stdout.strip():
            info("Log files modified in last 24h:")
            for f in result.stdout.splitlines():
                dim(f"  {f}")
        else:
            ok("No log files modified in last 24h")
    except Exception:
        warn("Could not check recently modified logs")

    print_summary()

    if not quick:
        pause()

# ── windows mode (text log parsing — works on Linux too if you copy logs over) ──
def run_windows(single_file=None, quick=False):
    clear()
    print(BANNER)
    print(f"\n{BLD}{Y}  [ WINDOWS MODE ]{RST}\n")

    is_windows = platform.system() == "Windows"

    if single_file:
        head(f"FILE: {single_file}")
        preview_file(single_file)
        content, err = read_log(single_file)
        if content:
            hits = scan_content(content, single_file)
            print_hits(hits, single_file)
        print_summary()
        if not quick:
            pause()
        return

    for category, paths in WINDOWS_LOGS.items():
        head(category)
        for path in paths:
            # on Linux, check if user copied the log over
            if not os.path.exists(path):
                dim(f"  {path} — not found")
                if not is_windows:
                    dim(f"  (copy Windows logs here to analyze on Linux)")
                continue

            # .evtx needs special parsing on Windows
            if path.endswith(".evtx"):
                if is_windows:
                    _parse_evtx_windows(path, category)
                else:
                    warn(f"  {path} — .evtx parsing requires Windows or python-evtx")
                    dim(f"  Install: pip install python-evtx")
                    _try_python_evtx(path)
                continue

            # plain text logs (PowerShell history etc.)
            content, err = read_log(path)
            if err:
                dim(f"  {path} — {err}")
                continue
            lines = content.splitlines()
            info(f"{path}  ({len(lines)} lines)")
            info(f"Preview (first {PREVIEW_LINES} lines):")
            for line in lines[:PREVIEW_LINES]:
                dim(f"    {line}")
            hits = scan_content(content, path)
            print_hits(hits, path)

    print_summary()
    if not quick:
        pause()

def _parse_evtx_windows(path, category):
    """Parse .evtx on Windows using wevtutil"""
    try:
        result = subprocess.run(
            ["wevtutil", "qe", path, "/f:text", "/c:50"],
            capture_output=True, text=True, timeout=30
        )
        content = result.stdout
        if not content.strip():
            ok(f"No recent events in {category}")
            return
        lines = content.splitlines()
        info(f"Last 50 events from {category}:")
        for line in lines[:PREVIEW_LINES]:
            dim(f"  {line}")
        # flag critical event IDs
        for eid, desc in WIN_EVENT_IDS.items():
            if f"EventID: {eid}" in content or f"Event ID: {eid}" in content:
                bad(f"EventID {eid} detected: {desc}")
                add_finding(R, "windows_events", path, f"EventID {eid}: {desc}")
    except Exception as e:
        warn(f"Could not parse {path}: {e}")

def _try_python_evtx(path):
    """Try python-evtx library if available"""
    try:
        import Evtx.Evtx as evtx
        import Evtx.Views as e_views
        with evtx.Evtx(path) as log:
            count = 0
            for record in log.records():
                if count >= 50:
                    break
                xml = record.xml()
                for eid, desc in WIN_EVENT_IDS.items():
                    if f"<EventID>{eid}</EventID>" in xml:
                        bad(f"EventID {eid}: {desc}")
                        add_finding(R, "windows_events", path, f"EventID {eid}: {desc}")
                count += 1
    except ImportError:
        dim("  python-evtx not installed — skipping .evtx parsing")
    except Exception as e:
        warn(f"  python-evtx error: {e}")

# ── summary ──────────────────────────────────────────────────
def print_summary():
    head("SUMMARY")
    if not FINDINGS:
        ok("No suspicious findings")
        return

    by_severity = {R: [], Y: [], G: []}
    for f in FINDINGS:
        by_severity.setdefault(f["severity"], []).append(f)

    critical = by_severity.get(R, [])
    warnings = by_severity.get(Y, [])

    if critical:
        print(f"\n  {R}{BLD}CRITICAL ({len(critical)}){RST}")
        for f in critical[:15]:
            src = f["source"].split("/")[-1]
            print(f"    {R}►{RST} [{f['category']}] {src}: {f['line'][:80]}")

    if warnings:
        print(f"\n  {Y}{BLD}WARNINGS ({len(warnings)}){RST}")
        for f in warnings[:15]:
            src = f["source"].split("/")[-1]
            print(f"    {Y}►{RST} [{f['category']}] {src}: {f['line'][:80]}")

    total = len(FINDINGS)
    print(f"\n  Total findings: {BLD}{total}{RST}")
    if total == 0:
        ok("System looks clean")
    elif total < 5:
        warn("Minor activity — review warnings above")
    else:
        bad("Multiple suspicious findings — investigate")

    # save report
    report_path = f"/tmp/mk-logs-{datetime.now().strftime('%Y%m%d-%H%M')}.txt"
    try:
        with open(report_path, "w") as rpt:
            rpt.write(f"MK-logs Report — {datetime.now()}\n")
            rpt.write("="*60 + "\n")
            for f in FINDINGS:
                rpt.write(f"[{f['category']}] {f['source']}: {f['line']}\n")
        ok(f"Report saved: {report_path}")
    except Exception:
        pass

# ── interactive menu ─────────────────────────────────────────
def menu():
    while True:
        clear()
        print(BANNER)
        print(f"  {BLD}[1]{RST}  Linux mode — scan all system logs")
        print(f"  {BLD}[2]{RST}  Windows mode — scan Windows event logs")
        print(f"  {BLD}[3]{RST}  Analyze a specific file")
        print(f"  {BLD}[4]{RST}  Quick scan (Linux, no pause)")
        print(f"  {BLD}[0]{RST}  Exit")
        print()
        choice = input(f"  {C}>{RST} ").strip()

        if choice == "1":
            run_linux()
        elif choice == "2":
            run_windows()
        elif choice == "3":
            path = input(f"\n  {C}Log file path:{RST} ").strip()
            if path:
                mode = input(f"  {C}Mode? (l=linux / w=windows):{RST} ").strip().lower()
                if mode == "w":
                    run_windows(single_file=path)
                else:
                    run_linux(single_file=path)
        elif choice == "4":
            run_linux(quick=True)
            pause()   # quick mode skips its own pause; from the menu we need one
        elif choice == "0":
            print(f"\n  {DIM}bye{RST}\n")
            sys.exit(0)

# ── entry point ──────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MK-logs — Log Analyzer")
    parser.add_argument("--linux",   action="store_true", help="Linux mode")
    parser.add_argument("--windows", action="store_true", help="Windows mode")
    parser.add_argument("--file",    type=str,            help="Analyze a specific log file")
    parser.add_argument("--quick",   action="store_true", help="Quick scan, no menu pause")
    args = parser.parse_args()

    if args.linux:
        run_linux(single_file=args.file, quick=args.quick)
    elif args.windows:
        run_windows(single_file=args.file, quick=args.quick)
    elif args.file:
        run_linux(single_file=args.file, quick=args.quick)
    elif args.quick:
        run_linux(quick=True)
    else:
        menu()
