"""
Backup engine for mirror copying and zip archiving with preview/dry-run support.
"""

import os
import shutil
import zipfile
import hashlib
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Callable, Tuple, Set
from pathlib import Path

from core.scanner import FileScanner, ScanEntry
from utils.patterns import IncludeExcludeFilter


class BackupMode(Enum):
    """Backup operation modes."""
    MIRROR = "mirror"
    ZIP = "zip"


class BackupAction(Enum):
    """Actions that can be taken during backup."""
    COPY = "copy"
    UPDATE = "update"
    SKIP = "skip"
    DELETE = "delete"  # Only for mirror mode


class BackupItem:
    """Represents an item to backup."""

    def __init__(self,
                 relative_path: str,
                 action: BackupAction,
                 source_path: Optional[str] = None,
                 dest_path: Optional[str] = None,
                 source_entry: Optional[ScanEntry] = None,
                 dest_entry: Optional[ScanEntry] = None):
        self.relative_path = relative_path
        self.action = action
        self.source_path = source_path
        self.dest_path = dest_path
        self.source_entry = source_entry
        self.dest_entry = dest_entry

    @property
    def size_delta(self) -> int:
        """Calculate size difference."""
        source_size = self.source_entry.size if self.source_entry else 0
        dest_size = self.dest_entry.size if self.dest_entry else 0
        return source_size - dest_size

    @property
    def is_dir(self) -> bool:
        """Check if this is a directory."""
        return self.source_entry.is_dir if self.source_entry else False


class BackupPreview:
    """Preview of backup operations before execution."""

    def __init__(self, source_dir: str, dest_dir: str, mode: BackupMode):
        self.source_dir = os.path.abspath(source_dir)
        self.dest_dir = os.path.abspath(dest_dir)
        self.mode = mode
        self.items: List[BackupItem] = []
        self.total_copy_size = 0
        self.total_update_size = 0
        self.total_delete_size = 0

    def add_item(self, item: BackupItem):
        """Add an item to the preview."""
        self.items.append(item)

        if item.action == BackupAction.COPY:
            self.total_copy_size += item.source_entry.size if item.source_entry else 0
        elif item.action == BackupAction.UPDATE:
            self.total_update_size += item.source_entry.size if item.source_entry else 0
        elif item.action == BackupAction.DELETE:
            self.total_delete_size += item.dest_entry.size if item.dest_entry else 0

    def get_summary(self) -> Dict[str, int]:
        """Get summary statistics."""
        actions = {}
        for item in self.items:
            actions[item.action.value] = actions.get(item.action.value, 0) + 1

        return {
            'total_items': len(self.items),
            'copy_count': actions.get('copy', 0),
            'update_count': actions.get('update', 0),
            'skip_count': actions.get('skip', 0),
            'delete_count': actions.get('delete', 0),
            'total_copy_size': self.total_copy_size,
            'total_update_size': self.total_update_size,
            'total_delete_size': self.total_delete_size,
            'net_size_delta': self.total_copy_size + self.total_update_size - self.total_delete_size
        }


class BackupEngine:
    """Handles backup operations with preview and execution."""

    def __init__(self):
        self.scanner = FileScanner(max_workers=2)  # Conservative for backup operations

    def create_preview(self,
                      source_dir: str,
                      dest_dir: str,
                      mode: BackupMode,
                      filter_rules: Optional[IncludeExcludeFilter] = None,
                      remove_extraneous: bool = False,
                      progress_callback: Optional[Callable[[str], None]] = None) -> BackupPreview:
        """
        Create a backup preview by comparing source and destination.

        Args:
            source_dir: Source directory to backup
            dest_dir: Destination directory for backup
            mode: Backup mode (mirror or zip)
            filter_rules: Include/exclude filter rules
            remove_extraneous: Whether to delete files not in source (mirror only)
            progress_callback: Callback for progress updates

        Returns:
            BackupPreview with proposed actions
        """
        preview = BackupPreview(source_dir, dest_dir, mode)

        if mode == BackupMode.ZIP:
            # For zip mode, just scan source and plan to copy everything
            if progress_callback:
                progress_callback("Scanning source directory...")

            source_results = self.scanner.scan(source_dir, filter_rules)
            for path, entry in source_results.items():
                if entry.is_dir:
                    continue  # Skip directories in zip mode

                rel_path = os.path.relpath(path, source_dir)
                item = BackupItem(
                    relative_path=rel_path,
                    action=BackupAction.COPY,
                    source_path=path,
                    source_entry=entry
                )
                preview.add_item(item)

        else:  # MIRROR mode
            if progress_callback:
                progress_callback("Scanning source and destination...")

            # Scan both directories
            source_results = self.scanner.scan(source_dir, filter_rules)
            dest_results = self.scanner.scan(dest_dir)

            # Convert dest results to relative paths from dest_dir
            dest_rel_map = {}
            for path, entry in dest_results.items():
                rel_path = os.path.relpath(path, dest_dir)
                dest_rel_map[rel_path] = (path, entry)

            # Compare source vs destination
            source_paths = set()
            for path, entry in source_results.items():
                rel_path = os.path.relpath(path, source_dir)
                source_paths.add(rel_path)

                if entry.is_dir:
                    continue  # Skip directories for now

                dest_info = dest_rel_map.get(rel_path)
                if dest_info:
                    dest_path, dest_entry = dest_info
                    # File exists in both - check if needs update
                    if self._needs_update(entry, dest_entry):
                        item = BackupItem(
                            relative_path=rel_path,
                            action=BackupAction.UPDATE,
                            source_path=path,
                            dest_path=dest_path,
                            source_entry=entry,
                            dest_entry=dest_entry
                        )
                        preview.add_item(item)
                    else:
                        # File exists and is up to date
                        item = BackupItem(
                            relative_path=rel_path,
                            action=BackupAction.SKIP,
                            source_path=path,
                            dest_path=dest_path,
                            source_entry=entry,
                            dest_entry=dest_entry
                        )
                        preview.add_item(item)
                else:
                    # File only in source - needs copying
                    dest_path = os.path.join(dest_dir, rel_path)
                    item = BackupItem(
                        relative_path=rel_path,
                        action=BackupAction.COPY,
                        source_path=path,
                        dest_path=dest_path,
                        source_entry=entry
                    )
                    preview.add_item(item)

            # Check for files to delete (only if remove_extraneous is True)
            if remove_extraneous:
                for rel_path, (dest_path, dest_entry) in dest_rel_map.items():
                    if rel_path not in source_paths:
                        item = BackupItem(
                            relative_path=rel_path,
                            action=BackupAction.DELETE,
                            dest_path=dest_path,
                            dest_entry=dest_entry
                        )
                        preview.add_item(item)

        return preview

    def execute_backup(self,
                      preview: BackupPreview,
                      dry_run: bool = False,
                      progress_callback: Optional[Callable[[str, float], None]] = None) -> Dict[str, List[str]]:
        """
        Execute the backup operations.

        Args:
            preview: BackupPreview with items to backup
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

        total_items = len([item for item in preview.items if item.action != BackupAction.SKIP])
        completed = 0

        if preview.mode == BackupMode.ZIP:
            # Special handling for zip mode
            return self._execute_zip_backup(preview, dry_run, progress_callback)

        # Mirror mode
        for item in preview.items:
            if item.action == BackupAction.SKIP:
                results['skipped'].append(f"Skipped: {item.relative_path}")
                continue

            try:
                if item.action == BackupAction.COPY:
                    self._copy_item(item, dry_run)
                    results['successful'].append(f"Copied: {item.relative_path}")
                elif item.action == BackupAction.UPDATE:
                    self._copy_item(item, dry_run)
                    results['successful'].append(f"Updated: {item.relative_path}")
                elif item.action == BackupAction.DELETE:
                    self._delete_item(item, dry_run)
                    results['successful'].append(f"Deleted: {item.relative_path}")

            except Exception as e:
                results['errors'].append(f"Error with {item.relative_path}: {str(e)}")

            completed += 1
            if progress_callback and total_items > 0:
                progress = completed / total_items
                progress_callback(item.relative_path, progress)

        return results

    def _execute_zip_backup(self,
                           preview: BackupPreview,
                           dry_run: bool = False,
                           progress_callback: Optional[Callable[[str, float], None]] = None) -> Dict[str, List[str]]:
        """Execute zip backup mode."""
        results = {
            'successful': [],
            'errors': [],
            'skipped': []
        }

        # Generate zip filename with timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        zip_name = f"backup_{timestamp}.zip"
        zip_path = os.path.join(preview.dest_dir, zip_name)

        if dry_run:
            results['successful'].append(f"Would create zip: {zip_path}")
            for item in preview.items:
                results['successful'].append(f"Would add: {item.relative_path}")
            return results

        try:
            # Check available space
            total_size = sum(item.source_entry.size for item in preview.items if item.source_entry)
            if not self._check_disk_space(preview.dest_dir, total_size):
                results['errors'].append("Insufficient disk space for zip backup")
                return results

            # Create zip file
            with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zip_file:
                total_items = len(preview.items)
                completed = 0

                for item in preview.items:
                    if item.source_path and item.source_entry:
                        # Add file to zip with relative path
                        zip_file.write(item.source_path, item.relative_path)
                        results['successful'].append(f"Added: {item.relative_path}")

                    completed += 1
                    if progress_callback and total_items > 0:
                        progress = completed / total_items
                        progress_callback(item.relative_path, progress)

            results['successful'].insert(0, f"Created zip archive: {zip_path}")

        except Exception as e:
            results['errors'].append(f"Zip creation failed: {str(e)}")

        return results

    def _needs_update(self, source_entry: ScanEntry, dest_entry: ScanEntry) -> bool:
        """Check if source file needs to be updated in destination."""
        # Different sizes
        if source_entry.size != dest_entry.size:
            return True

        # Source is newer
        if source_entry.mtime > dest_entry.mtime:
            return True

        return False

    def _copy_item(self, item: BackupItem, dry_run: bool):
        """Copy an item from source to destination."""
        if not item.source_path or not item.dest_path:
            raise ValueError("Missing source or destination path")

        if dry_run:
            return

        # Ensure destination directory exists
        dest_dir = os.path.dirname(item.dest_path)
        os.makedirs(dest_dir, exist_ok=True)

        # Copy file with metadata
        shutil.copy2(item.source_path, item.dest_path)

    def _delete_item(self, item: BackupItem, dry_run: bool):
        """Delete an item from destination."""
        if not item.dest_path:
            raise ValueError("Missing destination path")

        if dry_run:
            return

        if os.path.isdir(item.dest_path):
            shutil.rmtree(item.dest_path)
        else:
            os.remove(item.dest_path)

    def _check_disk_space(self, path: str, required_bytes: int) -> bool:
        """Check if there's enough disk space available."""
        try:
            stat = os.statvfs(path)
            available_bytes = stat.f_bavail * stat.f_frsize
            return available_bytes > required_bytes
        except (AttributeError, OSError):
            # statvfs not available on Windows, or other error
            # Conservative estimate: assume we have enough space
            return True

    def get_zip_info(self, zip_path: str) -> Dict:
        """Get information about a zip backup file."""
        info = {
            'path': zip_path,
            'size': 0,
            'file_count': 0,
            'created': None,
            'compression_ratio': 0.0
        }

        try:
            stat = os.stat(zip_path)
            info['size'] = stat.st_size
            info['created'] = datetime.fromtimestamp(stat.st_mtime)

            with zipfile.ZipFile(zip_path, 'r') as zip_file:
                uncompressed_size = 0
                for file_info in zip_file.filelist:
                    info['file_count'] += 1
                    uncompressed_size += file_info.file_size

                if uncompressed_size > 0:
                    info['compression_ratio'] = (uncompressed_size - stat.st_size) / uncompressed_size

        except Exception:
            pass

        return info
