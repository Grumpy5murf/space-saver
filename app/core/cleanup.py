"""
Windows AppData cleanup engine for identifying and removing unused application data.
"""

import os
import shutil
import psutil
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, List, Optional, Callable, Tuple, Set
from pathlib import Path

from core.scanner import FileScanner, ScanEntry


class AppDataScope(Enum):
    """AppData directory scopes to scan."""
    ROAMING = "Roaming"
    LOCAL = "Local"
    LOCAL_LOW = "LocalLow"


class CleanupFlag(Enum):
    """Flags indicating cleanup recommendations."""
    LARGE_SIZE = "large_size"      # Directory is unusually large
    STALE_DATA = "stale_data"      # No writes in a long time
    ORPHANED = "orphaned"         # Application no longer installed
    SAFE_TO_DELETE = "safe_to_delete"  # Generally safe to remove
    USE_WITH_CAUTION = "caution"   # Might cause issues if deleted


class CleanupItem:
    """Represents an AppData directory that can be cleaned up."""

    def __init__(self, path: str, scope: AppDataScope, app_name: str):
        self.path = path
        self.scope = scope
        self.app_name = app_name
        self.size = 0
        self.file_count = 0
        self.last_modified = datetime.min
        self.flags: Set[CleanupFlag] = set()
        self.description = ""

    @property
    def size_mb(self) -> float:
        """Get size in MB."""
        return self.size / (1024 * 1024)

    @property
    def is_safe_to_delete(self) -> bool:
        """Check if item is generally safe to delete."""
        return CleanupFlag.SAFE_TO_DELETE in self.flags

    @property
    def needs_caution(self) -> bool:
        """Check if deletion needs caution."""
        return CleanupFlag.USE_WITH_CAUTION in self.flags


class AppDataCleanup:
    """Handles scanning and cleanup of Windows AppData directories."""

    # Applications that are generally safe to clean
    SAFE_TO_CLEAN = {
        # Browsers
        "Mozilla", "Firefox", "Google", "Chrome", "Edge", "Opera",
        # Development tools
        "Microsoft Visual Studio", "JetBrains", "vscode", "Sublime Text",
        # Media players
        "VLC", "MPC", "PotPlayer", "foobar2000",
        # Office suites
        "Microsoft Office", "LibreOffice", "OpenOffice",
        # Utilities
        "7-Zip", "WinRAR", "Notepad++", "Everything",
        # Games and misc
        "Steam", "Epic Games", "Ubisoft", "EA Games"
    }

    # Applications that need caution when cleaning
    CAUTION_APPS = {
        # System components
        "Microsoft", "Windows", "System32",
        # Critical apps
        "Adobe", "Autodesk", "NVIDIA", "AMD", "Intel",
        # Security software
        "Avast", "AVG", "Kaspersky", "Norton", "McAfee"
    }

    def __init__(self):
        self.scanner = FileScanner(max_workers=2)
        self._app_paths: Dict[str, str] = {}  # app_name -> install_path

    def scan_appdata(self,
                    scopes: Set[AppDataScope],
                    progress_callback: Optional[Callable[[str], None]] = None) -> List[CleanupItem]:
        """
        Scan AppData directories for cleanup candidates.

        Args:
            scopes: Which AppData scopes to scan
            progress_callback: Callback for progress updates

        Returns:
            List of CleanupItem objects
        """
        cleanup_items = []

        for scope in scopes:
            if progress_callback:
                progress_callback(f"Scanning {scope.value}...")

            base_path = self._get_appdata_path(scope)
            if not base_path or not os.path.exists(base_path):
                continue

            # Scan the scope directory
            results = self.scanner.scan(base_path)

            # Group by application directory
            app_dirs = self._group_by_app(results, base_path)

            for app_name, items in app_dirs.items():
                cleanup_item = self._create_cleanup_item(app_name, items, scope)
                if cleanup_item:
                    cleanup_items.append(cleanup_item)

        # Apply heuristics and flagging
        self._apply_heuristics(cleanup_items)

        # Sort by size descending
        cleanup_items.sort(key=lambda x: x.size, reverse=True)

        return cleanup_items

    def _get_appdata_path(self, scope: AppDataScope) -> Optional[str]:
        """Get the path for the specified AppData scope."""
        import os

        if scope == AppDataScope.ROAMING:
            return os.environ.get('APPDATA')
        elif scope == AppDataScope.LOCAL:
            return os.environ.get('LOCALAPPDATA')
        elif scope == AppDataScope.LOCAL_LOW:
            # LocalLow is typically %USERPROFILE%\AppData\LocalLow
            user_profile = os.environ.get('USERPROFILE')
            if user_profile:
                return os.path.join(user_profile, 'AppData', 'LocalLow')

        return None

    def _group_by_app(self, scan_results: Dict[str, ScanEntry], base_path: str) -> Dict[str, List[ScanEntry]]:
        """Group scan results by application directory."""
        app_groups = {}

        for path, entry in scan_results.items():
            if not entry.is_dir:
                continue

            # Get relative path from base
            rel_path = os.path.relpath(path, base_path)

            # Split into parts to identify app directory
            parts = Path(rel_path).parts

            if len(parts) >= 1:
                app_name = parts[0]
                if app_name not in app_groups:
                    app_groups[app_name] = []
                app_groups[app_name].append(entry)

        return app_groups

    def _create_cleanup_item(self, app_name: str, entries: List[ScanEntry], scope: AppDataScope) -> Optional[CleanupItem]:
        """Create a CleanupItem from scan entries."""
        if not entries:
            return None

        # Find the root directory entry
        root_entries = [e for e in entries if e.path.endswith(f"\\{app_name}") or e.path.endswith(f"/{app_name}")]
        if not root_entries:
            return None

        root_entry = root_entries[0]

        item = CleanupItem(root_entry.path, scope, app_name)

        # Calculate totals
        for entry in entries:
            item.size += entry.total_size or entry.size
            item.file_count += 1

            # Track last modified
            entry_time = datetime.fromtimestamp(entry.mtime)
            if entry_time > item.last_modified:
                item.last_modified = entry_time

        # Basic size threshold check
        if item.size > 50 * 1024 * 1024:  # 50MB
            item.flags.add(CleanupFlag.LARGE_SIZE)

        return item

    def _apply_heuristics(self, items: List[CleanupItem]):
        """Apply cleanup heuristics and flagging."""
        now = datetime.now()

        for item in items:
            # Check if app is still installed
            if self._is_app_still_installed(item.app_name):
                # App still exists - check if data is stale
                days_old = (now - item.last_modified).days
                if days_old > 365:  # Not modified in a year
                    item.flags.add(CleanupFlag.STALE_DATA)
                    item.description = f"Last modified {days_old} days ago"
            else:
                # App no longer installed
                item.flags.add(CleanupFlag.ORPHANED)
                item.description = "Application no longer installed"

            # Determine safety
            if self._is_safe_to_clean(item.app_name):
                item.flags.add(CleanupFlag.SAFE_TO_DELETE)
            elif self._needs_caution(item.app_name):
                item.flags.add(CleanupFlag.USE_WITH_CAUTION)

    def _is_app_still_installed(self, app_name: str) -> bool:
        """Check if application is still installed."""
        # Check common installation locations
        check_paths = [
            os.environ.get('PROGRAMFILES', ''),
            os.environ.get('PROGRAMFILES(X86)', ''),
            os.environ.get('LOCALAPPDATA', ''),
            os.environ.get('APPDATA', '')
        ]

        for base_path in check_paths:
            if not base_path:
                continue

            # Look for app directories
            app_path = os.path.join(base_path, app_name)
            if os.path.exists(app_path):
                return True

        # Check if it's a known system app
        system_apps = {"Microsoft", "Windows", "System32"}
        if any(system_app in app_name for system_app in system_apps):
            return True

        return False

    def _is_safe_to_clean(self, app_name: str) -> bool:
        """Check if app data is generally safe to clean."""
        return any(safe_app in app_name for safe_app in self.SAFE_TO_CLEAN)

    def _needs_caution(self, app_name: str) -> bool:
        """Check if app data needs caution when cleaning."""
        return any(caution_app in app_name for caution_app in self.CAUTION_APPS)

    def delete_items(self,
                    items: List[CleanupItem],
                    use_recycle_bin: bool = True,
                    dry_run: bool = False,
                    progress_callback: Optional[Callable[[str, float], None]] = None) -> Dict[str, List[str]]:
        """
        Delete selected cleanup items.

        Args:
            items: List of CleanupItem to delete
            use_recycle_bin: Whether to use recycle bin (vs permanent delete)
            dry_run: If True, only simulate operations
            progress_callback: Callback with (current_item, progress)

        Returns:
            Dictionary with success/error lists
        """
        results = {
            'successful': [],
            'errors': [],
            'skipped': []
        }

        total_items = len(items)
        completed = 0

        for item in items:
            try:
                if use_recycle_bin and not dry_run:
                    # Use send2trash if available
                    try:
                        import send2trash
                        send2trash.send2trash(item.path)
                        results['successful'].append(f"Moved to recycle bin: {item.app_name}")
                    except ImportError:
                        # Fallback to permanent delete
                        shutil.rmtree(item.path)
                        results['successful'].append(f"Deleted: {item.app_name}")
                elif not dry_run:
                    # Permanent delete
                    shutil.rmtree(item.path)
                    results['successful'].append(f"Permanently deleted: {item.app_name}")
                else:
                    # Dry run
                    results['successful'].append(f"Would delete: {item.app_name}")

            except Exception as e:
                results['errors'].append(f"Error deleting {item.app_name}: {str(e)}")

            completed += 1
            if progress_callback and total_items > 0:
                progress = completed / total_items
                progress_callback(item.app_name, progress)

        return results

    def get_appdata_summary(self, items: List[CleanupItem]) -> Dict:
        """Get summary statistics for AppData cleanup."""
        total_size = sum(item.size for item in items)
        large_items = [item for item in items if CleanupFlag.LARGE_SIZE in item.flags]
        orphaned_items = [item for item in items if CleanupFlag.ORPHANED in item.flags]
        safe_items = [item for item in items if item.is_safe_to_delete]

        return {
            'total_items': len(items),
            'total_size': total_size,
            'large_items_count': len(large_items),
            'orphaned_items_count': len(orphaned_items),
            'safe_items_count': len(safe_items),
            'large_size_total': sum(item.size for item in large_items),
            'orphaned_size_total': sum(item.size for item in orphaned_items),
            'safe_size_total': sum(item.size for item in safe_items)
        }


class SystemStorageAnalyzer:
    """Analyzes system storage and provides cleanup recommendations."""
    
    @staticmethod
    def get_drive_info() -> List[Dict]:
        """
        Get information about all drives.
        
        Returns:
            List of dictionaries with drive information
        """
        drives = []
        
        for partition in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(partition.mountpoint)
                drives.append({
                    'device': partition.device,
                    'mountpoint': partition.mountpoint,
                    'fstype': partition.fstype,
                    'total': usage.total,
                    'used': usage.used,
                    'free': usage.free,
                    'percent': usage.percent
                })
            except (PermissionError, OSError):
                continue
                
        return drives
        
    @staticmethod
    def get_temp_directories() -> List[Dict]:
        """
        Get information about temporary directories.
        
        Returns:
            List of dictionaries with temp directory info
        """
        temp_dirs = []
        
        # Windows temp directories
        if os.name == 'nt':
            paths = [
                os.environ.get('TEMP', ''),
                os.environ.get('TMP', ''),
                r'C:\Windows\Temp'
            ]
        else:
            paths = ['/tmp', '/var/tmp']
            
        for path in paths:
            if path and os.path.exists(path):
                try:
                    total_size = 0
                    file_count = 0
                    
                    for root, dirs, files in os.walk(path):
                        for file in files:
                            try:
                                filepath = os.path.join(root, file)
                                total_size += os.path.getsize(filepath)
                                file_count += 1
                            except (OSError, PermissionError):
                                continue
                                
                    temp_dirs.append({
                        'path': path,
                        'size': total_size,
                        'file_count': file_count
                    })
                except (PermissionError, OSError):
                    continue
                    
        return temp_dirs
        
    @staticmethod
    def get_recycle_bin_size() -> Optional[int]:
        """
        Get size of recycle bin (Windows only).
        
        Returns:
            Size in bytes or None if not available
        """
        if os.name != 'nt':
            return None
            
        try:
            total_size = 0
            # Check all drives for recycle bin
            for drive_letter in 'CDEFGHIJKLMNOPQRSTUVWXYZ':
                recycle_path = f'{drive_letter}:\\$Recycle.Bin'
                if os.path.exists(recycle_path):
                    for root, dirs, files in os.walk(recycle_path):
                        for file in files:
                            try:
                                filepath = os.path.join(root, file)
                                total_size += os.path.getsize(filepath)
                            except (OSError, PermissionError):
                                continue
            return total_size
        except Exception:
            return None
            
    @staticmethod
    def get_folder_size(path: str) -> int:
        """
        Get total size of a folder recursively.
        
        Args:
            path: Path to folder
            
        Returns:
            Size in bytes
        """
        total_size = 0
        
        try:
            for root, dirs, files in os.walk(path):
                for file in files:
                    try:
                        filepath = os.path.join(root, file)
                        total_size += os.path.getsize(filepath)
                    except (OSError, PermissionError):
                        continue
        except (OSError, PermissionError):
            pass
            
        return total_size
        
    @staticmethod
    def get_common_locations() -> List[Dict]:
        """
        Get sizes of common user locations.
        
        Returns:
            List of dictionaries with location info
        """
        locations = []
        
        if os.name == 'nt':
            user_profile = os.environ.get('USERPROFILE', '')
            common_paths = {
                'Desktop': os.path.join(user_profile, 'Desktop'),
                'Documents': os.path.join(user_profile, 'Documents'),
                'Downloads': os.path.join(user_profile, 'Downloads'),
                'Pictures': os.path.join(user_profile, 'Pictures'),
                'Videos': os.path.join(user_profile, 'Videos'),
                'Music': os.path.join(user_profile, 'Music')
            }
        else:
            home = os.path.expanduser('~')
            common_paths = {
                'Desktop': os.path.join(home, 'Desktop'),
                'Documents': os.path.join(home, 'Documents'),
                'Downloads': os.path.join(home, 'Downloads'),
                'Pictures': os.path.join(home, 'Pictures'),
                'Videos': os.path.join(home, 'Videos'),
                'Music': os.path.join(home, 'Music')
            }
            
        for name, path in common_paths.items():
            if os.path.exists(path):
                try:
                    size = SystemStorageAnalyzer.get_folder_size(path)
                    locations.append({
                        'name': name,
                        'path': path,
                        'size': size
                    })
                except Exception:
                    continue
                    
        return locations
