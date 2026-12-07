"""
Real-time log viewer for agent_runner output
Makes it easier to see what's happening
"""

import time
import os
from collections import defaultdict

class LogViewer:
    def __init__(self, alert_file='alerts.txt'):
        self.alert_file = alert_file
        self.stats = defaultdict(int)
    
    def watch_alerts(self):
        """Watch alerts file in real-time"""
        print("="*60)
        print("KEYLOGGER DETECTION AGENT - LIVE MONITOR")
        print("="*60)
        print("\nWatching for alerts... (Ctrl+C to stop)\n")
        
        last_size = 0
        
        try:
            while True:
                if os.path.exists(self.alert_file):
                    current_size = os.path.getsize(self.alert_file)
                    
                    if current_size > last_size:
                        with open(self.alert_file, 'r', encoding='utf-8') as f:
                            f.seek(last_size)
                            new_content = f.read()
                            
                            if new_content.strip():
                                self.display_alert(new_content)
                        
                        last_size = current_size
                
                time.sleep(2)
        
        except KeyboardInterrupt:
            print("\n\nStopped monitoring.")
            self.show_stats()
    
    def display_alert(self, content):
        """Display alert with formatting"""
        import json
        
        for line in content.strip().split('\n'):
            if not line.strip():
                continue
            
            try:
                alert = json.loads(line)
                
                # Color codes
                confidence = alert.get('confidence', 'UNKNOWN')
                if confidence == 'HIGH':
                    color = '\033[91m'  # Red
                    symbol = '🔴'
                elif confidence == 'MEDIUM':
                    color = '\033[93m'  # Yellow
                    symbol = '🟡'
                else:
                    color = '\033[92m'  # Green
                    symbol = '🟢'
                
                reset = '\033[0m'
                
                print(f"\n{color}{'='*60}{reset}")
                print(f"{symbol} {color}ALERT: {confidence} CONFIDENCE{reset}")
                print(f"{'='*60}")
                print(f"Process: {alert.get('process_name', 'Unknown')}")
                print(f"PID: {alert.get('pid', '?')}")
                print(f"Path: {alert.get('process_path', 'Unknown')[:70]}")
                print(f"Category: {alert.get('category', 'Unknown')}")
                print(f"Threat Score: {alert.get('score', 0)}")
                print(f"Signals: {alert.get('signal_summary', 'None')}")
                print(f"Time: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(alert.get('timestamp', time.time())))}")
                print(f"{color}{'='*60}{reset}\n")
                
                self.stats[confidence] += 1
            
            except json.JSONDecodeError:
                pass
    
    def show_stats(self):
        """Show statistics"""
        print("\n" + "="*60)
        print("SESSION STATISTICS")
        print("="*60)
        print(f"Total HIGH alerts: {self.stats['HIGH']}")
        print(f"Total MEDIUM alerts: {self.stats['MEDIUM']}")
        print(f"Total LOW alerts: {self.stats['LOW']}")
        print(f"Total alerts: {sum(self.stats.values())}")
        print("="*60)


if __name__ == '__main__':
    viewer = LogViewer()
    viewer.watch_alerts()