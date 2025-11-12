"""
Directory synchronization engine with preview and conflict resolution.
"""

import os
import shutil
import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Callable, Set
from pathlib import Path

from core.diff import DiffItem, DiffType, DirectoryDiff


class SyncAction(Enum):
    """Actions that can be taken during sync."""
    COPY = "copy"
    DELETE = "delete"
    UPDATE = "update"
    SKIP = "skip"


class ConflictResolution(Enum):
    """How to resolve conflicts."""
    SOURCE_WINS = "source_wins"
    DESTINATION_WINS = "destination_wins"
    NEWER_WINS = "newer_wins"
    ASK_USER = "ask_user"


@dataclass
class SyncItem:
    """Represents an item to sync."""
    relative_path: str
    action: SyncAction
    source_path: Optional[str] = None
    dest_path: Optional[str] = None
    source_size: int = 0
    dest_size: int = 0
    source_mtime: float = 0
    dest_mtime: float = 0
    is_dir: bool = False
    conflict: bool = False
    conflict_reason: Optional[str] = None

    @property
    def size_delta(self) -> int:
        """Calculate size difference."""
        return self.source_size - self.dest_size


class SyncPreview:
    """Preview of sync operations before execution."""

    def __init__(self, source_dir: str, dest_dir: str):
        self.source_dir = os.path.abspath(source_dir)
        self.dest_dir = os.path.abspath(dest_dir)
        self.items: List[SyncItem] = []
        self.total_copy_size = 0
        self.total_delete_size = 0
        self.conflicts: List[SyncItem] = []

    def add_item(self, item: SyncItem):
        """Add an item to the preview."""
        self.items.append(item)

        if item.action == SyncAction.COPY:
            self.total_copy_size += item.source_size
        elif item.action == SyncAction.DELETE:
            self.total_delete_size += item.dest_size

        if item.conflict:
            self.conflicts.append(item)

    def get_summary(self) -> Dict[str, int]:
        """Get summary statistics."""
        actions = {}
        for item in self.items:
            actions[item.action.value] = actions.get(item.action.value, 0) + 1

        return {
            'total_items': len(self.items),
            'copy_count': actions.get('copy', 0),
            'delete_count': actions.get('delete', 0),
            'update_count': actions.get('update', 0),
            'skip_count': actions.get('skip', 0),
            'conflicts': len(self.conflicts),
            'total_copy_size': self.total_copy_size,
            'total_delete_size': self.total_delete_size,
            'net_size_delta': self.total_copy_size - self.total_delete_size
        }


class DirectorySync:
    """Handles directory synchronization with conflict resolution."""

    def __init__(self,
                 source_dir: str,
                 dest_dir: str,
                 conflict_resolution: ConflictResolution = ConflictResolution.NEWER_WINS):
        """
        Initialize sync.

        Args:
            source_dir: Source directory
            dest_dir: Destination directory
            conflict_resolution: How to handle conflicts
        """
        self.source_dir = os.path.abspath(source_dir)
        self.dest_dir = os.path.abspath(dest_dir)
        self.conflict_resolution = conflict_resolution

    def generate_preview(self,
                        include_filters: Optional[Set[str]] = None,
                        exclude_filters: Optional[Set[str]] = None) -> SyncPreview:
        """
        Generate a preview of sync operations.

        Args:
            include_filters: File patterns to include
            exclude_filters: File patterns to exclude

        Returns:
            SyncPreview with proposed actions
        """
        preview = SyncPreview(self.source_dir, self.dest_dir)

        # Get differences
        diff_engine = DirectoryDiff(self.source_dir, self.dest_dir)
        differences = diff_engine.compute_quick_diff()

        # Convert differences to sync items
        for diff in differences:
            # Apply filters
            if include_filters and not any(p in diff.path for p in include_filters):
                continue
            if exclude_filters and any(p in diff.path for p in exclude_filters):
                continue

            sync_item = self._diff_to_sync_item(diff)
            if sync_item:
                preview.add_item(sync_item)

        return preview

    def _diff_to_sync_item(self, diff: DiffItem) -> Optional[SyncItem]:
        """Convert a diff item to a sync item."""
        item = SyncItem(
            relative_path=diff.path,
            action=SyncAction.SKIP,  # Default
            is_dir=diff.is_dir
        )

        if diff.diff_type == DiffType.ADDED:
            # File exists in source but not destination
            item.action = SyncAction.COPY
            item.source_path = os.path.join(self.source_dir, diff.path)
            item.dest_path = os.path.join(self.dest_dir, diff.path)
            if diff.new_entry:
                item.source_size = diff.new_entry.size
                item.source_mtime = diff.new_entry.mtime

        elif diff.diff_type == DiffType.REMOVED:
            # File exists in destination but not source
            item.action = SyncAction.DELETE
            item.dest_path = os.path.join(self.dest_dir, diff.path)
            if diff.old_entry:
                item.dest_size = diff.old_entry.size
                item.dest_mtime = diff.old_entry.mtime

        elif diff.diff_type == DiffType.MODIFIED:
            # File exists in both but differs
            item.source_path = os.path.join(self.source_dir, diff.path)
            item.dest_path = os.path.join(self.dest_dir, diff.path)

            if diff.old_entry and diff.new_entry:
                item.source_size = diff.new_entry.size
                item.source_mtime = diff.new_entry.mtime
                item.dest_size = diff.old_entry.size
                item.dest_mtime = diff.old_entry.mtime

            # Determine if there's a conflict
            conflict = self._check_conflict(diff)
            if conflict:
                item.conflict = True
                item.conflict_reason = conflict
                item.action = self._resolve_conflict(diff)
            else:
                item.action = SyncAction.UPDATE

        return item if item.action != SyncAction.SKIP else None

    def _check_conflict(self, diff: DiffItem) -> Optional[str]:
        """Check if there's a conflict that needs resolution."""
        if not (diff.old_entry and diff.new_entry):
            return None

        # Both files modified since last sync (simplified check)
        # In a real implementation, you'd compare against a baseline
        if diff.mtime_changed and diff.size_delta != 0:
            return "Both files modified"

        return None

    def _resolve_conflict(self, diff: DiffItem) -> SyncAction:
        """Resolve a conflict based on policy."""
        if self.conflict_resolution == ConflictResolution.SOURCE_WINS:
            return SyncAction.COPY
        elif self.conflict_resolution == ConflictResolution.DESTINATION_WINS:
            return SyncAction.SKIP
        elif self.conflict_resolution == ConflictResolution.NEWER_WINS:
            if diff.new_entry and diff.old_entry:
                if diff.new_entry.mtime > diff.old_entry.mtime:
                    return SyncAction.COPY
                else:
                    return SyncAction.SKIP
        elif self.conflict_resolution == ConflictResolution.ASK_USER:
            # In GUI, this would prompt user
            return SyncAction.SKIP

        return SyncAction.SKIP

    def execute_sync(self,
                    preview: SyncPreview,
                    progress_callback: Optional[Callable[[str, float], None]] = None,
                    dry_run: bool = False) -> Dict[str, List[str]]:
        """
        Execute the sync operations.

        Args:
            preview: SyncPreview with items to sync
            progress_callback: Callback for progress updates
            dry_run: If True, only simulate operations

        Returns:
            Dictionary with success/error lists
        """
        results = {
            'successful': [],
            'errors': [],
            'skipped': []
        }

        total_items = len([item for item in preview.items if item.action != SyncAction.SKIP])
        completed = 0

        for item in preview.items:
            if item.action == SyncAction.SKIP:
                results['skipped'].append(f"Skipped: {item.relative_path}")
                continue

            try:
                if item.action == SyncAction.COPY:
                    self._copy_item(item, dry_run)
                    results['successful'].append(f"Copied: {item.relative_path}")
                elif item.action == SyncAction.DELETE:
                    self._delete_item(item, dry_run)
                    results['successful'].append(f"Deleted: {item.relative_path}")
                elif item.action == SyncAction.UPDATE:
                    self._update_item(item, dry_run)
                    results['successful'].append(f"Updated: {item.relative_path}")

            except Exception as e:
                results['errors'].append(f"Error with {item.relative_path}: {str(e)}")

            completed += 1
            if progress_callback:
                progress = completed / total_items if total_items > 0 else 1.0
                progress_callback(item.relative_path, progress)

        return results

    def _copy_item(self, item: SyncItem, dry_run: bool):
        """Copy an item from source to destination."""
        if not item.source_path or not item.dest_path:
            raise ValueError("Missing source or destination path")

        if dry_run:
            return

        # Ensure destination directory exists
        dest_dir = os.path.dirname(item.dest_path)
        os.makedirs(dest_dir, exist_ok=True)

        if item.is_dir:
            shutil.copytree(item.source_path, item.dest_path, dirs_exist_ok=True)
        else:
            shutil.copy2(item.source_path, item.dest_path)

    def _delete_item(self, item: SyncItem, dry_run: bool):
        """Delete an item from destination."""
        if not item.dest_path:
            raise ValueError("Missing destination path")

        if dry_run:
            return

        if item.is_dir:
            shutil.rmtree(item.dest_path)
        else:
            os.remove(item.dest_path)

    def _update_item(self, item: SyncItem, dry_run: bool):
        """Update an item (copy newer version)."""
        self._copy_item(item, dry_run)
