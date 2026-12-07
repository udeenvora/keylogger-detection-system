"""
Advanced Behavioral Monitoring
Detects suspicious behaviors beyond simple hooks
"""

import psutil
import os
import winreg
from pathlib import Path

class BehavioralMonitor:
    """Advanced behavioral signal detection"""
    
    @staticmethod
    def detect_persistence_mechanisms(pid, process_name):
        """
        Check if process has created persistence mechanisms
        
        Returns:
            list: List of persistence indicators found
        """
        persistence_found = []
        
        try:
            # Check startup folder
            startup_paths = [
                os.path.expandvars(r'%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup'),
                os.path.expandvars(r'%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup')
            ]
            
            for startup_path in startup_paths:
                if os.path.exists(startup_path):
                    for file in os.listdir(startup_path):
                        # Check if file was recently created (within last hour)
                        filepath = os.path.join(startup_path, file)
                        try:
                            mtime = os.path.getmtime(filepath)
                            if time.time() - mtime < 3600:  # Last hour
                                # Check if it references our process
                                if process_name.lower() in file.lower():
                                    persistence_found.append(f'Startup: {file}')
                        except:
                            pass
            
            # Check common registry Run keys
            run_keys = [
                (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Run'),
                (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\RunOnce'),
            ]
            
            for hive, key_path in run_keys:
                try:
                    key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            if process_name.lower() in value.lower():
                                persistence_found.append(f'Registry: {key_path}\\{name}')
                            i += 1
                        except OSError:
                            break
                    winreg.CloseKey(key)
                except:
                    pass
        
        except Exception as e:
            pass  # Fail silently for permission errors
        
        return persistence_found
    
    @staticmethod
    def detect_suspicious_network_behavior(pid):
        """
        Detect suspicious network connections
        
        Returns:
            list: List of suspicious network activities
        """
        suspicious = []
        
        try:
            process = psutil.Process(pid)
            connections = process.connections(kind='inet')
            
            # Suspicious ports
            SUSPICIOUS_PORTS = {
                21: 'FTP',
                25: 'SMTP',
                587: 'SMTP',
                465: 'SMTPS',
                23: 'Telnet',
                3389: 'RDP',
                4444: 'Metasploit',
                5555: 'ADB',
                8080: 'HTTP-Proxy'
            }
            
            for conn in connections:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    remote_port = conn.raddr.port
                    
                    # Check suspicious ports
                    if remote_port in SUSPICIOUS_PORTS:
                        suspicious.append({
                            'type': 'suspicious_port',
                            'port': remote_port,
                            'protocol': SUSPICIOUS_PORTS[remote_port],
                            'remote_ip': conn.raddr.ip
                        })
                    
                    # Check for unusual high ports (potential C2)
                    if remote_port > 49152 and remote_port != 443:
                        suspicious.append({
                            'type': 'high_port',
                            'port': remote_port,
                            'remote_ip': conn.raddr.ip
                        })
        
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        
        return suspicious
    
    @staticmethod
    def check_suspicious_location(exe_path):
        """Check if executable is in suspicious location"""
        if not exe_path:
            return False
        
        path_lower = exe_path.lower()
        
        suspicious_indicators = [
            'temp\\',
            'tmp\\',
            'downloads\\',
            'appdata\\local\\temp\\',
            'programdata\\temp\\',
            '$recycle.bin',
            'users\\public\\'
        ]
        
        return any(indicator in path_lower for indicator in suspicious_indicators)
    
    @staticmethod
    def get_process_threads(pid):
        """Get thread count for process"""
        try:
            process = psutil.Process(pid)
            return process.num_threads()
        except:
            return 0
    
    @staticmethod
    def get_process_cpu_percent(pid, interval=1.0):
        """Get CPU usage for process"""
        try:
            process = psutil.Process(pid)
            return process.cpu_percent(interval=interval)
        except:
            return 0.0
    
    @staticmethod
    def has_keyboard_hooks(pid):
        """
        Detect if process likely uses keyboard hooks
        This is a simplified check - real implementation would require
        checking loaded DLLs or using API hooking
        """
        try:
            process = psutil.Process(pid)
            
            # Check if user32.dll is loaded (required for hooks)
            # This is a weak indicator - many processes load user32.dll
            # In production, you'd check for SetWindowsHookEx calls
            
            # For now, return False to avoid false positives
            # You can implement proper DLL checking here
            
            return False  # Placeholder
        except:
            return False


import time  # Add at top