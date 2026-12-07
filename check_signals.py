"""
Check what signals would be generated for test process
"""

from process_profiler import ProcessProfile
from detection_engine import DetectionEngine
from behavioral_monitor import BehavioralMonitor
import os

# Simulate test_suspicious.py
proc_info = {
    'name': 'python.exe',
    'exe': 'C:\\Windows\\Temp\\test_suspicious.py',
    'is_signed': False,
    'is_microsoft_signed': False,
    'pid': 1234
}

print("Testing signal generation for test process:")
print(f"Path: {proc_info['exe']}")
print()

# Classify
category = ProcessProfile.classify(proc_info)
print(f"Category: {category}")
print()

# Check signals
monitor = BehavioralMonitor()
engine = DetectionEngine()

print("Signals that would be generated:")

# Location check
if monitor.check_suspicious_location(proc_info['exe']):
    weight = engine.SIGNAL_WEIGHTS[category]['suspicious_location']
    print(f"  ✓ suspicious_location: weight={weight}")

# Unsigned check
if not proc_info['is_signed']:
    weight = engine.SIGNAL_WEIGHTS[category]['unsigned']
    print(f"  ✓ unsigned: weight={weight}")

# Calculate total
engine.add_signal(1234, 'suspicious_location', category, proc_info)
engine.add_signal(1234, 'unsigned', category, proc_info)

score = engine.get_process_score(1234)
print(f"\nTotal score: {score}")
print(f"Threshold (MEDIUM): {engine.ALERT_THRESHOLD_MEDIUM}")
print(f"Threshold (HIGH): {engine.ALERT_THRESHOLD_HIGH}")

if score >= engine.ALERT_THRESHOLD_MEDIUM:
    print("\n✓ WOULD TRIGGER ALERT")
else:
    print(f"\n✗ WOULD NOT TRIGGER (need {engine.ALERT_THRESHOLD_MEDIUM - score:.2f} more)")