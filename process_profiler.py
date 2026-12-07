"""
Process Profile Classification System
Categorizes processes into trust levels to reduce false positives
"""

import os
import hashlib
from pathlib import Path

class ProcessProfile:
    """Classifies processes into trust categories for context-aware detection"""
    
    # Known process categories
    SYSTEM_CRITICAL = {
        'explorer.exe', 'svchost.exe', 'csrss.exe', 'winlogon.exe',
        'services.exe', 'lsass.exe', 'dwm.exe', 'taskhost.exe',
        'taskhostw.exe', 'rundll32.exe', 'conhost.exe'
    }
    
    KNOWN_UI_APPS = {
        'discord.exe', 'slack.exe', 'teams.exe', 'code.exe',
        'spotify.exe', 'obs64.exe', 'obs32.exe', 'steam.exe',
        'epicgameslauncher.exe', 'zoom.exe', 'skype.exe',
        'notepad++.exe', 'sublime_text.exe', 'atom.exe',
        'pycharm64.exe', 'idea64.exe', 'devenv.exe'
    }
    
    BROWSERS = {
        'chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe',
        'opera.exe', 'iexplore.exe', 'msedgewebview2.exe'
    }
    
    SUSPICIOUS_PATHS = [
        'temp', 'tmp', 'downloads', 'appdata\\local\\temp',
        'users\\public', 'programdata\\temp', 'recycler',
        'recycle.bin', '$recycle.bin'
    ]
    
    TRUSTED_PATHS = [
        'windows\\system32', 'windows\\syswow64',
        'program files', 'program files (x86)',
        'windows\\microsoft.net'
    ]
    
    @staticmethod
    def classify(process_info):
        """
        Classify process into a trust category
        
        Args:
            process_info: dict with keys: name, exe, is_signed, is_microsoft_signed
            
        Returns:
            str: Category name (TRUSTED_SYSTEM, KNOWN_UI_APPLICATION, etc.)
        """
        name = process_info.get('name', '').lower()
        path = process_info.get('exe', '').lower()
        is_signed = process_info.get('is_signed', False)
        is_microsoft = process_info.get('is_microsoft_signed', False)
        
        # Priority 1: System critical processes
        if name in ProcessProfile.SYSTEM_CRITICAL:
            return 'TRUSTED_SYSTEM'
        
        # Priority 2: Microsoft signed (very reliable)
        if is_microsoft:
            return 'TRUSTED_SYSTEM'
        
        # Priority 3: Check if in trusted Windows paths
        if any(trusted in path for trusted in ProcessProfile.TRUSTED_PATHS):
            return 'TRUSTED_SYSTEM'
        
        # Priority 4: Known UI applications (expected to use input APIs)
        if name in ProcessProfile.KNOWN_UI_APPS:
            return 'KNOWN_UI_APPLICATION'
        
        # Priority 5: Browsers (also use input hooks for various features)
        if name in ProcessProfile.BROWSERS:
            return 'KNOWN_UI_APPLICATION'
        
        # Priority 6: Suspicious location check
        if any(sus in path for sus in ProcessProfile.SUSPICIOUS_PATHS):
            return 'SUSPICIOUS_LOCATION'
        
        # Priority 7: Unsigned executables
        if not is_signed:
            return 'UNSIGNED_UNKNOWN'
        
        # Default: Regular signed user application
        return 'USER_APPLICATION'
    
    @staticmethod
    def get_expected_behaviors(category):
        """
        Returns expected behaviors for each category
        Useful for explaining why something is/isn't flagged
        """
        behaviors = {
            'TRUSTED_SYSTEM': {
                'keyboard_hooks': 'common',
                'network': 'common',
                'persistence': 'expected',
                'high_cpu': 'rare'
            },
            'KNOWN_UI_APPLICATION': {
                'keyboard_hooks': 'expected',  # For shortcuts, push-to-talk
                'network': 'expected',
                'persistence': 'uncommon',
                'high_cpu': 'occasional'
            },
            'USER_APPLICATION': {
                'keyboard_hooks': 'uncommon',
                'network': 'varies',
                'persistence': 'uncommon',
                'high_cpu': 'varies'
            },
            'SUSPICIOUS_LOCATION': {
                'keyboard_hooks': 'suspicious',
                'network': 'suspicious',
                'persistence': 'very_suspicious',
                'high_cpu': 'varies'
            },
            'UNSIGNED_UNKNOWN': {
                'keyboard_hooks': 'highly_suspicious',
                'network': 'suspicious',
                'persistence': 'highly_suspicious',
                'high_cpu': 'varies'
            }
        }
        return behaviors.get(category, behaviors['USER_APPLICATION'])
    
    @staticmethod
    def compute_hash(filepath):
        """Compute SHA256 hash of a file"""
        try:
            sha256 = hashlib.sha256()
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except:
            return None