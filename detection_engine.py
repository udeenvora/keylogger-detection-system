"""
Fixed Multi-Signal Correlation Engine
Key fixes:
  1. All detected signals are actually fed into the engine (not just logged)
  2. MIN_OBSERVATION_TIME reduced / bypassed for multi-signal processes
  3. has_alerted resets if score keeps climbing (re-alert on escalation)
  4. Debug mode shows live score per process so you can see why alerts fire/don't
"""

import time
import psutil
import os
import winreg
from collections import defaultdict
from datetime import datetime


# ── Signal weights (unchanged from your original) ────────────────────────────
SIGNAL_WEIGHTS = {
    'TRUSTED_SYSTEM': {
        'keyboard_hook': 0.1,
        'network_activity': 0.05,
        'persistence': 0.3,
        'unsigned': 0.0,
        'suspicious_location': 0.8,
        'high_cpu': 0.1,
        'clipboard_access': 0.2,
        'sustained_execution': 0.05,
        'interpreter_in_temp': 0.3,
    },
    'KNOWN_UI_APPLICATION': {
        'keyboard_hook': 0.2,
        'network_activity': 0.1,
        'persistence': 0.5,
        'unsigned': 0.3,
        'suspicious_location': 0.6,
        'high_cpu': 0.1,
        'clipboard_access': 0.3,
        'sustained_execution': 0.1,
        'interpreter_in_temp': 0.5,
    },
    'USER_APPLICATION': {
        'keyboard_hook': 0.5,
        'network_activity': 0.2,
        'persistence': 0.6,
        'unsigned': 0.4,
        'suspicious_location': 0.7,
        'high_cpu': 0.2,
        'clipboard_access': 0.4,
        'sustained_execution': 0.2,
        'interpreter_in_temp': 0.6,
    },
    'SUSPICIOUS_LOCATION': {
        'keyboard_hook': 0.8,
        'network_activity': 0.5,
        'persistence': 0.9,
        'unsigned': 0.6,
        'suspicious_location': 0.7,
        'high_cpu': 0.3,
        'clipboard_access': 0.7,
        'sustained_execution': 0.3,
        'interpreter_in_temp': 0.7,
    },
    'UNSIGNED_UNKNOWN': {
        'keyboard_hook': 0.9,
        'network_activity': 0.6,
        'persistence': 0.9,
        'unsigned': 0.5,           # +0.5
        'suspicious_location': 0.8,# +0.8  → total already 1.3 → LOW alert
        'high_cpu': 0.3,
        'clipboard_access': 0.8,
        'sustained_execution': 0.4,# +0.4  → total 1.7 → MEDIUM
        'interpreter_in_temp': 0.7,# +0.7  → total 2.4 → HIGH  ✓
    },
}

ALERT_THRESHOLD_HIGH   = 2.0
ALERT_THRESHOLD_MEDIUM = 1.5
ALERT_THRESHOLD_LOW    = 1.0

# ── Tunable knobs ─────────────────────────────────────────────────────────────
MIN_OBSERVATION_TIME     = 30    # seconds – waived if score ≥ HIGH threshold
SIGNAL_EXPIRY_TIME       = 300   # 5 min
SUSTAINED_EXEC_SECONDS   = 30    # alive this long → emit sustained_execution signal
HIGH_PORT_THRESHOLD      = 49152
SCAN_INTERVAL            = 3     # seconds between full scans

SUSPICIOUS_DIRS = [
    'temp', 'tmp', 'downloads',
    'appdata\\local\\temp',
    'appdata\\roaming',
    'programdata',
    'recycle',
]

TRUSTED_WIN_PATHS = [
    r'c:\windows',
    r'c:\program files',
    r'c:\program files (x86)',
]


# ── ProcessScore (extended) ───────────────────────────────────────────────────

class ProcessScore:
    def __init__(self, pid, category, process_info):
        self.pid          = pid
        self.category     = category
        self.process_info = process_info
        self.signals      = []
        self.first_seen   = time.time()
        self.has_alerted  = False
        self.last_score   = 0.0
        # Track which one-time signals already fired so we don't double-count
        self._fired: set  = set()

    def add_signal(self, signal_type: str, weight: float):
        self.signals.append({
            'type':      signal_type,
            'weight':    weight,
            'timestamp': time.time(),
        })

    def add_signal_once(self, signal_type: str, weight: float):
        """Idempotent – only adds the signal if not already present."""
        if signal_type not in self._fired:
            self._fired.add(signal_type)
            self.add_signal(signal_type, weight)
            return True
        return False

    def get_total_score(self) -> float:
        return sum(s['weight'] for s in self.signals)

    def remove_expired_signals(self, max_age: float):
        cutoff = time.time() - max_age
        removed = [s for s in self.signals if s['timestamp'] < cutoff]
        self.signals = [s for s in self.signals if s['timestamp'] >= cutoff]
        for s in removed:
            self._fired.discard(s['type'])

    def signal_summary(self) -> str:
        counts: dict = defaultdict(int)
        for s in self.signals:
            counts[s['type']] += 1
        parts = [f"{k}(x{v})" if v > 1 else k for k, v in counts.items()]
        return ", ".join(parts)


# ── Detection Engine ──────────────────────────────────────────────────────────

class DetectionEngine:

    def __init__(self, alert_callback=None, debug: bool = False):
        """
        alert_callback: callable(alert_dict) – called whenever an alert fires.
                        If None, alerts are printed to stdout.
        debug:          print per-process scores on every scan.
        """
        self.process_scores: dict[int, ProcessScore] = {}
        self.alert_history  = []
        self.alert_callback = alert_callback
        self.debug          = debug

    # ── Public API ────────────────────────────────────────────────────────────

    def feed_process(self, proc: psutil.Process):
        """
        Main entry point.  Call this for every process on every scan tick.
        Internally extracts all signals and feeds them into scoring.
        """
        try:
            pid  = proc.pid
            name = proc.name()
            exe  = ""
            try:
                exe = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            category = self._categorise(name, exe)

            # Init tracking
            if pid not in self.process_scores:
                self.process_scores[pid] = ProcessScore(
                    pid, category,
                    {'name': name, 'exe': exe, 'pid': pid}
                )

            score_obj = self.process_scores[pid]
            score_obj.remove_expired_signals(SIGNAL_EXPIRY_TIME)

            # ── Emit all applicable signals ───────────────────────────────
            self._emit_signals(proc, score_obj, name, exe, category)

            # ── Evaluate ──────────────────────────────────────────────────
            alert = self._evaluate(score_obj)
            if alert:
                self._fire_alert(alert)

            if self.debug:
                score = score_obj.get_total_score()
                if score > 0:
                    age = int(time.time() - score_obj.first_seen)
                    print(f"  [DBG] {name}({pid}) cat={category} "
                          f"score={score:.2f} age={age}s "
                          f"signals=[{score_obj.signal_summary()}]")

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    def add_signal(self, pid: int, signal_type: str,
                   process_category: str, process_info: dict):
        """
        Backward-compatible API called by the agent layer.
        Feeds a single named signal into scoring for the given pid.
        Returns an alert dict if threshold is crossed, else None.
        """
        if pid not in self.process_scores:
            self.process_scores[pid] = ProcessScore(
                pid, process_category, process_info)

        score_obj = self.process_scores[pid]
        score_obj.remove_expired_signals(SIGNAL_EXPIRY_TIME)

        weight = SIGNAL_WEIGHTS.get(
            process_category, SIGNAL_WEIGHTS['UNSIGNED_UNKNOWN']
        ).get(signal_type, 0.3)

        added = score_obj.add_signal_once(signal_type, weight)

        if self.debug and added:
            print(f"  [DBG] +signal '{signal_type}' weight={weight:.1f} "
                  f"pid={pid} total={score_obj.get_total_score():.2f}")

        alert = self._evaluate(score_obj)
        if alert:
            self._fire_alert(alert)
        return alert

    def cleanup_dead_processes(self, active_pids):
        dead = set(self.process_scores) - set(active_pids)
        for pid in dead:
            del self.process_scores[pid]

    def reset_process(self, pid: int):
        self.process_scores.pop(pid, None)

    # ── Internal: signal extraction ───────────────────────────────────────────

    def _emit_signals(self, proc, score_obj: ProcessScore,
                      name: str, exe: str, category: str):
        weights = SIGNAL_WEIGHTS.get(category, SIGNAL_WEIGHTS['UNSIGNED_UNKNOWN'])
        exe_lower = exe.lower()

        # 1. Unsigned executable
        if not self._is_signed(exe):
            score_obj.add_signal_once('unsigned', weights['unsigned'])

        # 2. Suspicious location
        exe_dir = os.path.dirname(exe_lower)
        for sus in SUSPICIOUS_DIRS:
            if sus in exe_dir:
                score_obj.add_signal_once(
                    'suspicious_location', weights['suspicious_location'])
                break

        # 3. Python/script interpreter running from temp
        if name.lower() in ('python.exe', 'pythonw.exe',
                             'wscript.exe', 'cscript.exe'):
            try:
                cmdline = " ".join(proc.cmdline()).lower()
                for sus in SUSPICIOUS_DIRS:
                    if sus in cmdline:
                        score_obj.add_signal_once(
                            'interpreter_in_temp',
                            weights.get('interpreter_in_temp', 0.5))
                        break
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        # 4. Persistence registry keys
        if self._has_persistence(exe):
            score_obj.add_signal_once('persistence', weights['persistence'])

        # 5. Suspicious network connections (re-emittable, capped)
        net_count = score_obj.signals.count if False else \
            sum(1 for s in score_obj.signals if s['type'] == 'network_activity')
        if net_count < 3:
            try:
                for c in proc.connections(kind='inet'):
                    if c.raddr and c.raddr.port > HIGH_PORT_THRESHOLD:
                        score_obj.add_signal(
                            'network_activity', weights['network_activity'])
                        break
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        # 6. Keyboard hook via pynput DLL in memory maps
        try:
            for m in proc.memory_maps():
                if 'pynput' in m.path.lower():
                    score_obj.add_signal_once(
                        'keyboard_hook', weights['keyboard_hook'])
                    break
        except (psutil.AccessDenied, psutil.NoSuchProcess,
                NotImplementedError):
            pass

        # 7. Sustained execution (fires once after threshold)
        age = time.time() - score_obj.first_seen
        if age >= SUSTAINED_EXEC_SECONDS:
            score_obj.add_signal_once(
                'sustained_execution', weights.get('sustained_execution', 0.3))

    # ── Internal: evaluation ──────────────────────────────────────────────────

    def _evaluate(self, score_obj: ProcessScore):
        """Returns alert dict or None."""
        current_score = score_obj.get_total_score()

        # Determine confidence level
        if current_score >= ALERT_THRESHOLD_HIGH:
            confidence = 'HIGH'
        elif current_score >= ALERT_THRESHOLD_MEDIUM:
            confidence = 'MEDIUM'
        elif current_score >= ALERT_THRESHOLD_LOW:
            confidence = 'LOW'
        else:
            return None

        # Temporal gate — waived for HIGH confidence (multi-signal = obvious)
        age = time.time() - score_obj.first_seen
        if age < MIN_OBSERVATION_TIME and confidence != 'HIGH':
            return None

        # Don't re-alert at the same confidence level
        if score_obj.has_alerted and current_score <= score_obj.last_score + 0.3:
            return None

        score_obj.has_alerted = True
        score_obj.last_score  = current_score

        return {
            'timestamp':    time.time(),
            'pid':          score_obj.pid,
            'process_name': score_obj.process_info.get('name'),
            'process_path': score_obj.process_info.get('exe'),
            'category':     score_obj.category,
            'score':        round(current_score, 2),
            'confidence':   confidence,
            'signals':      [
                {'type': s['type'], 'weight': s['weight'], 'time': s['timestamp']}
                for s in score_obj.signals
            ],
            'signal_summary': score_obj.signal_summary(),
        }

    def _fire_alert(self, alert: dict):
        self.alert_history.append(alert)
        ts   = datetime.fromtimestamp(alert['timestamp']).strftime('%H:%M:%S')
        name = alert['process_name']
        pid  = alert['pid']
        conf = alert['confidence']
        sc   = alert['score']
        sigs = alert['signal_summary']

        msg = (f"[{ts}] 🚨 KEYLOGGER DETECTED — {name} (PID {pid})  "
               f"confidence={conf}  score={sc}  signals=[{sigs}]")

        if self.alert_callback:
            self.alert_callback(msg)
        else:
            print(msg)

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _is_signed(exe: str) -> bool:
        if not exe:
            return False
        exe_lower = exe.lower()
        return any(exe_lower.startswith(p) for p in TRUSTED_WIN_PATHS)

    @staticmethod
    def _categorise(name: str, exe: str) -> str:
        exe_lower = exe.lower() if exe else ''
        if DetectionEngine._is_signed(exe):
            return 'TRUSTED_SYSTEM'
        for sus in SUSPICIOUS_DIRS:
            if sus in exe_lower:
                return 'SUSPICIOUS_LOCATION'
        return 'UNSIGNED_UNKNOWN'

    @staticmethod
    def _has_persistence(exe: str) -> bool:
        if not exe:
            return False
        RUN_KEYS = [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ]
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for key_path in RUN_KEYS:
                try:
                    with winreg.OpenKey(root, key_path) as key:
                        i = 0
                        while True:
                            try:
                                _, val, _ = winreg.EnumValue(key, i)
                                if exe.lower() in val.lower():
                                    return True
                                i += 1
                            except OSError:
                                break
                except OSError:
                    pass
        return False


# ── Stand-alone monitor loop (used when no GUI) ───────────────────────────────

def monitor_loop(debug: bool = True):
    engine = DetectionEngine(debug=debug)
    print(f"[{datetime.now():%H:%M:%S}] ✓ Monitoring started successfully")
    print(f"  Thresholds: LOW={ALERT_THRESHOLD_LOW}  "
          f"MEDIUM={ALERT_THRESHOLD_MEDIUM}  HIGH={ALERT_THRESHOLD_HIGH}")
    print(f"  Observation gate: {MIN_OBSERVATION_TIME}s "
          f"(waived for HIGH confidence)\n")

    while True:
        active_pids = []
        for proc in psutil.process_iter(['pid', 'name']):
            active_pids.append(proc.pid)
            engine.feed_process(proc)
        engine.cleanup_dead_processes(active_pids)
        time.sleep(SCAN_INTERVAL)


if __name__ == '__main__':
    try:
        monitor_loop(debug=True)
    except KeyboardInterrupt:
        print('\nStopped.')