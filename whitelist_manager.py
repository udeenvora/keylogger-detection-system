"""
Whitelist Management System - Fixed
Changes:
  1. Massively expanded default trusted names/paths/publishers
  2. Added 'by_name_pattern' — prefix/substring matching for app families
     (catches ArmouryCrate.Service.exe, ArmouryCrate.UserSession.exe, etc.)
  3. Added 'by_path_prefix' — trust entire install directories
  4. Fixed missing `import time` (was at bottom of file)
  5. is_trusted() now checks patterns and path prefixes
"""

import json
import os
import time
from pathlib import Path


class WhitelistManager:

    def __init__(self, whitelist_file='whitelist.json'):
        self.whitelist_file = whitelist_file
        self.whitelist = self.load_whitelist()

    # ── Default database ───────────────────────────────────────────────────────

    @staticmethod
    def _default_whitelist() -> dict:
        return {

            # ── Exact SHA256 hashes (most trusted, populated at runtime) ──────
            'by_hash': {},

            # ── Exact executable paths ────────────────────────────────────────
            'by_path': [
                # Core Windows
                r'C:\Windows\explorer.exe',
                r'C:\Windows\System32\svchost.exe',
                r'C:\Windows\System32\dwm.exe',
                r'C:\Windows\System32\conhost.exe',
                r'C:\Windows\System32\taskhostw.exe',
                r'C:\Windows\System32\lsass.exe',
                r'C:\Windows\System32\csrss.exe',
                r'C:\Windows\System32\wininit.exe',
                r'C:\Windows\System32\winlogon.exe',
                r'C:\Windows\System32\services.exe',
                r'C:\Windows\System32\spoolsv.exe',
                r'C:\Windows\System32\smss.exe',
                r'C:\Windows\System32\MidiSrv.exe',
                r'C:\Windows\System32\WmiApSrv.exe',
                r'C:\Windows\System32\WmiPrvSE.exe',
                r'C:\Windows\System32\backgroundTaskHost.exe',
                r'C:\Windows\System32\RuntimeBroker.exe',
                r'C:\Windows\System32\SearchIndexer.exe',
                r'C:\Windows\System32\audiodg.exe',
                r'C:\Windows\System32\dllhost.exe',
                r'C:\Windows\System32\msdtc.exe',
                r'C:\Windows\System32\wbem\WmiPrvSE.exe',
            ],

            # ── Trusted path prefixes (anything under these dirs is trusted) ──
            'by_path_prefix': [
                # Windows itself
                r'c:\windows\system32',
                r'c:\windows\syswow64',
                r'c:\windows\winsxs',
                # Microsoft Edge / WebView2
                r'c:\program files (x86)\microsoft\edge',
                r'c:\program files\microsoft\edge',
                # ASUS / ROG ecosystem  ← fixes your false positives
                r'c:\program files (x86)\asus',
                r'c:\program files\asus',
                r'c:\windows\system32\asus',
                # Common trusted vendors
                r'c:\program files\windowsapps',
                r'c:\program files (x86)\common files\microsoft shared',
            ],

            # ── Exact process names ───────────────────────────────────────────
            'by_name': [
                # Windows core
                'explorer.exe', 'svchost.exe', 'dwm.exe', 'conhost.exe',
                'lsass.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe',
                'services.exe', 'spoolsv.exe', 'smss.exe', 'taskhostw.exe',
                'taskmgr.exe', 'msdtc.exe', 'audiodg.exe', 'dllhost.exe',
                'RuntimeBroker.exe', 'SearchIndexer.exe', 'WmiPrvSE.exe',
                'backgroundTaskHost.exe', 'MidiSrv.exe', 'WmiApSrv.exe',
                # Shell / UX
                'ShellExperienceHost.exe', 'StartMenuExperienceHost.exe',
                'OpenConsole.exe', 'WindowsTerminal.exe',
                'ApplicationFrameHost.exe', 'SystemSettings.exe',
                # Microsoft Edge family  ← fixes your edge false positives
                'msedge.exe', 'msedgewebview2.exe',
                # ASUS / ROG  ← fixes your armory/rog false positives
                'ArmouryCrate.Service.exe',
                'ArmouryCrate.UserSessionHelper.exe',
                'ArmouryCrate.SocketServer.exe',
                'ROGLiveService.exe',
                'asus_framework.exe',
                'AsusCertService.exe',
                'AsusUpdateCheck.exe',
                'AsusFanControlService.exe',
                'LightingService.exe',
                # Common dev tools (won't flag your own terminal)
                'powershell.exe', 'pwsh.exe', 'cmd.exe',
                'WindowsTerminal.exe', 'wt.exe',
                'Code.exe', 'code.exe',
                # Security / AV
                'MsMpEng.exe', 'NisSrv.exe', 'SecurityHealthService.exe',
                # Common apps seen in false positives
                'Discord.exe',
                'vgtray.exe',           # Valorant / Riot Vanguard tray
                'SearchHost.exe',       # Windows Search
                'LockApp.exe',          # Windows lock screen
            ],

            # ── Name patterns (substring match, case-insensitive) ─────────────
            # Catches entire app families without listing every variant.
            'by_name_pattern': [
                'armourycrate',     # ArmouryCrate.*
                'asusupdatecheck',
                'asuscert',
                'asusfan',
                'roglive',          # ROGLiveService.*
                'rog',              # ROG* helper processes
                'asus_framework',
                'msedge',           # msedge* variants
                'edgewebview',
                'snipping tool',
                'snippingtool',
                'discord',          # Discord.exe (multiple PIDs normal)
                'vgtray',           # Riot Vanguard tray
                'searchhost',       # Windows Search host
            ],

            # ── Trusted publishers ────────────────────────────────────────────
            'by_publisher': [
                'Microsoft Corporation',
                'Microsoft Windows',
                'Microsoft Windows Publisher',
                'ASUSTeK Computer Inc.',
                'ASUS',
            ],
        }

    # ── Load / save ────────────────────────────────────────────────────────────

    def load_whitelist(self) -> dict:
        default = self._default_whitelist()

        if os.path.exists(self.whitelist_file):
            try:
                with open(self.whitelist_file, 'r') as f:
                    loaded = json.load(f)
                # Merge: add any new default keys the saved file doesn't have
                for key, value in default.items():
                    if key not in loaded:
                        loaded[key] = value
                    elif isinstance(value, list):
                        # Add new default entries the user hasn't removed
                        for item in value:
                            if item not in loaded[key]:
                                loaded[key].append(item)
                return loaded
            except Exception as e:
                print(f"[Whitelist] Error loading whitelist: {e}, using defaults")
                return default
        else:
            self.save_whitelist(default)
            return default

    def save_whitelist(self, data=None):
        try:
            with open(self.whitelist_file, 'w') as f:
                json.dump(data or self.whitelist, f, indent=4)
        except Exception as e:
            print(f"[Whitelist] Error saving: {e}")

    # ── Trust checks ───────────────────────────────────────────────────────────

    def is_trusted(self, process_info: dict) -> bool:
        """
        Return True if the process should be skipped by the detection engine.
        Checks (in order of specificity):
          1. SHA256 hash
          2. Exact path
          3. Path prefix  ← NEW
          4. Exact name
          5. Name pattern ← NEW
          6. Publisher
        """
        name      = process_info.get('name', '').lower()
        path      = process_info.get('exe', '').lower()
        sha256    = process_info.get('sha256', '')
        publisher = process_info.get('publisher', '')

        # 1. Hash
        if sha256 and sha256 in self.whitelist.get('by_hash', {}):
            return True

        # 2. Exact path
        trusted_paths = [p.lower() for p in self.whitelist.get('by_path', [])]
        if path and path in trusted_paths:
            return True

        # 3. Path prefix  ← NEW
        for prefix in self.whitelist.get('by_path_prefix', []):
            if path.startswith(prefix.lower()):
                return True

        # 4. Exact name
        trusted_names = [n.lower() for n in self.whitelist.get('by_name', [])]
        if name in trusted_names:
            return True

        # 5. Name pattern  ← NEW
        for pattern in self.whitelist.get('by_name_pattern', []):
            if pattern.lower() in name:
                return True

        # 6. Publisher
        if publisher and publisher in self.whitelist.get('by_publisher', []):
            return True

        return False

    # ── Mutations ──────────────────────────────────────────────────────────────

    def add_to_whitelist(self, process_info: dict, method: str = 'name'):
        """
        Whitelist a process at runtime (e.g. from GUI 'Mark as trusted' button).
        method: 'hash' | 'path' | 'path_prefix' | 'name' | 'name_pattern' | 'publisher'
        """
        if method == 'hash' and process_info.get('sha256'):
            self.whitelist['by_hash'][process_info['sha256']] = {
                'name':              process_info.get('name'),
                'path':              process_info.get('exe'),
                'added_timestamp':   time.time(),
            }

        elif method == 'path' and process_info.get('exe'):
            lst = self.whitelist.setdefault('by_path', [])
            if process_info['exe'] not in lst:
                lst.append(process_info['exe'])

        elif method == 'path_prefix' and process_info.get('exe'):
            prefix = os.path.dirname(process_info['exe'])
            lst = self.whitelist.setdefault('by_path_prefix', [])
            if prefix not in lst:
                lst.append(prefix)

        elif method == 'name' and process_info.get('name'):
            lst = self.whitelist.setdefault('by_name', [])
            if process_info['name'] not in lst:
                lst.append(process_info['name'])

        elif method == 'name_pattern' and process_info.get('name'):
            # Store the full name as a substring pattern
            pattern = process_info['name'].lower().replace('.exe', '')
            lst = self.whitelist.setdefault('by_name_pattern', [])
            if pattern not in lst:
                lst.append(pattern)

        elif method == 'publisher' and process_info.get('publisher'):
            lst = self.whitelist.setdefault('by_publisher', [])
            if process_info['publisher'] not in lst:
                lst.append(process_info['publisher'])

        self.save_whitelist()
        print(f"[Whitelist] Added {process_info.get('name')} via {method}")

    def remove_from_whitelist(self, identifier: str, method: str = 'name') -> bool:
        try:
            key_map = {
                'hash':         'by_hash',
                'path':         'by_path',
                'path_prefix':  'by_path_prefix',
                'name':         'by_name',
                'name_pattern': 'by_name_pattern',
                'publisher':    'by_publisher',
            }
            key = key_map.get(method)
            if not key:
                return False

            target = self.whitelist.get(key, {} if method == 'hash' else [])
            if method == 'hash':
                target.pop(identifier, None)
            elif identifier in target:
                target.remove(identifier)

            self.save_whitelist()
            return True
        except Exception as e:
            print(f"[Whitelist] Error removing: {e}")
            return False

    # ── Stats ──────────────────────────────────────────────────────────────────

    def get_whitelist_stats(self) -> dict:
        return {
            'total_hashes':        len(self.whitelist.get('by_hash', {})),
            'total_paths':         len(self.whitelist.get('by_path', [])),
            'total_path_prefixes': len(self.whitelist.get('by_path_prefix', [])),
            'total_names':         len(self.whitelist.get('by_name', [])),
            'total_patterns':      len(self.whitelist.get('by_name_pattern', [])),
            'total_publishers':    len(self.whitelist.get('by_publisher', [])),
        }