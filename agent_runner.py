"""
agent_runner.py — Full process visibility + broader detection
Now logs ALL processes with their trust decision, not just suspicious ones.
Shows: [TRUSTED], [SIGNED], [WATCHING], [ALERT] for every process.
"""

import psutil
import time
import json
import os

ALERTS_FILE   = 'alerts.txt'
SCAN_INTERVAL = 5
SUSTAINED_MIN = 30

SIGNED_PREFIXES = (
    'c:\\windows',
    'c:\\program files',
    'c:\\programdata\\microsoft',
)

SUSPICIOUS_DIRS = [
    'appdata\\local\\temp', 'appdata\\roaming',
    '\\temp\\', '\\tmp\\', '\\downloads\\',
    '/temp/', '/tmp/', '/downloads/',
]

KERNEL_PSEUDO = {
    'system', 'registry', 'memcompression', 'secure system', 'vmmem', 'unknown',
}

# Processes trusted by name — shown as [TRUSTED] and skipped
TRUSTED_NAMES = {
    # Windows core
    'explorer.exe','svchost.exe','dwm.exe','conhost.exe','lsass.exe',
    'csrss.exe','wininit.exe','winlogon.exe','services.exe','spoolsv.exe',
    'smss.exe','taskhostw.exe','taskmgr.exe','audiodg.exe','dllhost.exe',
    'runtimebroker.exe','searchindexer.exe','wmiprvse.exe',
    'backgroundtaskhost.exe','midisrv.exe','wmiapsvr.exe',
    'shellexperiencehost.exe','startmenuexperiencehost.exe',
    'openconsole.exe','windowsterminal.exe','searchhost.exe','lockapp.exe',
    'fontdrvhost.exe','sihost.exe','ctfmon.exe','textinputhost.exe',
    # Microsoft apps
    'msedge.exe','msedgewebview2.exe','officeclicktorun.exe',
    'mpdefendercoreservice.exe','msmpeng.exe','nissrv.exe',
    'securityhealthservice.exe','securityhealthsystray.exe',
    'presentationfontcache.exe','warp-svc.exe','wslservice.exe',
    'crossdeviceresume.exe','appactions.exe','helperservice.exe',
    'onedrive.exe','teams.exe','outlook.exe','word.exe','excel.exe',
    # ASUS / ROG
    'armourycrate.service.exe','armourycrate.usersessionhelper.exe',
    'armourycrate.socketserver.exe','rogliveservice.exe',
    'asus_framework.exe','asuscertservice.exe','lightingservice.exe',
    # Gaming / common apps
    'discord.exe','vgtray.exe','steam.exe','epicgameslauncher.exe',
    'code.exe','cursor.exe','powershell.exe','pwsh.exe','cmd.exe',
    'spotify.exe','slack.exe','zoom.exe','chrome.exe','firefox.exe',
    # Pseudo-processes
    'memcompression','registry',
}

INTERPRETER_NAMES = {'python.exe', 'pythonw.exe', 'wscript.exe', 'cscript.exe'}

# Additional suspicious name patterns (partial match)
SUSPICIOUS_NAME_PATTERNS = [
    'keylog', 'hookspy', 'spyware', 'ratclient', 'stealer',
    'grabber', 'dumper', 'injector', 'loader', 'dropper',
]

_state: dict = {}
_seen_pids: set = set()   # all pids we've ever logged, avoid re-logging trusted


def is_signed(exe: str) -> bool:
    return bool(exe) and exe.lower().startswith(SIGNED_PREFIXES)


def in_suspicious_path(s: str) -> bool:
    if not s:
        return False
    return any(d in s.lower() for d in SUSPICIOUS_DIRS)


def has_suspicious_name(name: str) -> bool:
    nl = name.lower()
    return any(p in nl for p in SUSPICIOUS_NAME_PATTERNS)


def get_cmdline(proc) -> str:
    try:
        return " ".join(proc.cmdline())
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return ""


def get_cwd(proc) -> str:
    try:
        return proc.cwd()
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return ""


def write_alert(pid, name, exe, score, signals):
    confidence = 'HIGH' if score >= 2.0 else ('MEDIUM' if score >= 1.5 else 'LOW')
    alert = {
        'timestamp': time.time(), 'pid': pid,
        'process_name': name, 'process_path': exe,
        'category': 'SUSPICIOUS_LOCATION' if in_suspicious_path(exe + get_cwd(psutil.Process(pid))) else 'UNSIGNED_UNKNOWN',
        'score': round(score, 2), 'confidence': confidence,
        'signals': signals, 'signal_summary': ', '.join(signals),
    }
    try:
        with open(ALERTS_FILE, 'a', encoding='utf-8') as f:
            f.write(json.dumps(alert) + '\n')
    except Exception:
        pass
    print(f"[ALERT] {confidence} — {name} (PID {pid}) "
          f"score={score:.1f} signals={signals}")


def scan():
    now = time.time()

    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        try:
            pid  = proc.info['pid']
            name = proc.info['name'] or 'Unknown'
            exe  = proc.info['exe']  or ''
            namel = name.lower()

            if pid == 0:
                continue

            # ── Kernel pseudo-processes ────────────────────────────────────
            if not exe and namel.replace('.exe','') in KERNEL_PSEUDO:
                if pid not in _seen_pids:
                    _seen_pids.add(pid)
                    print(f"[KERNEL ] {name} (PID {pid}) — kernel object, skipped")
                continue

            if not exe:
                continue

            # ── Trusted by name ────────────────────────────────────────────
            if namel in TRUSTED_NAMES:
                if pid not in _seen_pids:
                    _seen_pids.add(pid)
                    print(f"[TRUSTED] {name} (PID {pid}) — whitelisted")
                continue

            # ── Signed by path ─────────────────────────────────────────────
            if is_signed(exe):
                if pid not in _seen_pids:
                    _seen_pids.add(pid)
                    print(f"[SIGNED ] {name} (PID {pid}) — trusted path: "
                          f"{exe[:60]}")
                continue

            # ── Unseen suspicious candidate — score it ─────────────────────
            if pid not in _state:
                _seen_pids.add(pid)
                cmdline = get_cmdline(proc)
                cwd     = get_cwd(proc)

                is_sus_loc = (in_suspicious_path(exe) or
                              in_suspicious_path(cwd) or
                              in_suspicious_path(cmdline))
                is_sus_name = has_suspicious_name(name)

                cat = 'SUSPICIOUS_LOCATION' if is_sus_loc else 'UNSIGNED_UNKNOWN'
                print(f"[WATCH  ] {name} (PID {pid}) — Category: {cat}")

                _state[pid] = {
                    'first_seen': now, 'score': 0.0,
                    'signals': set(), 'alerted': False,
                    'name': name, 'exe': exe,
                }
                st = _state[pid]

                # Signal scoring
                def add(sig, weight, label=None):
                    st['signals'].add(sig)
                    st['score'] += weight
                    print(f"  └─ Signal: {label or sig}  (+{weight})")

                add('unsigned', 0.5)

                if is_sus_loc:
                    add('suspicious_location', 0.8,
                        f"suspicious_location (cwd={cwd[:45]})")

                if namel in INTERPRETER_NAMES:
                    if in_suspicious_path(cmdline) or in_suspicious_path(cwd):
                        add('interpreter_in_temp', 0.7)

                if is_sus_name:
                    add('suspicious_name', 1.0,
                        f"suspicious_name_pattern ({name})")

            st = _state[pid]

            # Sustained execution bonus
            if (now - st['first_seen'] >= SUSTAINED_MIN
                    and 'sustained_execution' not in st['signals']):
                st['signals'].add('sustained_execution')
                st['score'] += 0.4
                print(f"[WATCH  ] {name} (PID {pid}) — "
                      f"sustained {int(now-st['first_seen'])}s  "
                      f"score={st['score']:.1f}")

            # Fire alert
            if st['score'] >= 1.5 and not st['alerted']:
                st['alerted'] = True
                write_alert(pid, st['name'], st['exe'],
                            st['score'], list(st['signals']))

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Cleanup dead pids
    alive = {p.pid for p in psutil.process_iter(['pid'])}
    for pid in list(_state):
        if pid not in alive:
            del _state[pid]
    _seen_pids.intersection_update(alive)


def main():
    open(ALERTS_FILE, 'w').close()
    print("[Agent] Keylogger Detection Agent v2 initialized")
    print("[Agent] Starting monitoring loop...\n")
    print("  Legend: [KERNEL] [TRUSTED] [SIGNED] [WATCH] [ALERT]")
    print("  Only [WATCH] processes are scored for suspicious behaviour\n")
    while True:
        try:
            scan()
            time.sleep(SCAN_INTERVAL)
        except KeyboardInterrupt:
            print("\n[Agent] Stopped.")
            break
        except Exception as e:
            print(f"[Agent] Error: {e}")
            time.sleep(5)


if __name__ == '__main__':
    main()