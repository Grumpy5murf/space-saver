"""
Diff engine for comparing scan snapshots and directories.
"""

import os
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple
from pathlib import Path

from core.scanner import ScanEntry


class DiffType(Enum):
    """Types of differences between snapshots."""
    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"
    SIZE_CHANGED = "size_changed"
    MOVED = "moved"


@dataclass
class DiffItem:
    """Represents a single difference item."""
    diff_type: DiffType
    path: str
    old_entry: Optional[ScanEntry] = None
    new_entry: Optional[ScanEntry] = None
    size_delta: int = 0
    mtime_changed: bool = False

    @property
    def is_dir(self) -> bool:
        """Check if this diff item represents a directory."""
        return (self.old_entry and self.old_entry.is_dir) or (self.new_entry and self.new_entry.is_dir)


class SnapshotDiff:
    """Computes and represents differences between two snapshots."""

    def __init__(self, old_snapshot: Dict[str, ScanEntry], new_snapshot: Dict[str, ScanEntry]):
        """
        Initialize diff.

        Args:
            old_snapshot: Older snapshot (dict path -> ScanEntry)
            new_snapshot: Newer snapshot (dict path -> ScanEntry)
        """
        self.old_snapshot = old_snapshot
        self.new_snapshot = new_snapshot
        self.differences: List[DiffItem] = []
        self._computed = False

    def compute(self) -> List[DiffItem]:
        """Compute the differences between snapshots."""
        if self._computed:
            return self.differences

        old_paths = set(self.old_snapshot.keys())
        new_paths = set(self.new_snapshot.keys())

        # Find added and removed items
        added_paths = new_paths - old_paths
        removed_paths = old_paths - new_paths
        common_paths = old_paths & new_paths

        # Process added items
        for path in added_paths:
            entry = self.new_snapshot[path]
            self.differences.append(DiffItem(
                diff_type=DiffType.ADDED,
                path=path,
                new_entry=entry
            ))

        # Process removed items
        for path in removed_paths:
            entry = self.old_snapshot[path]
            self.differences.append(DiffItem(
                diff_type=DiffType.REMOVED,
                path=path,
                old_entry=entry
            ))

        # Process modified items
        for path in common_paths:
            old_entry = self.old_snapshot[path]
            new_entry = self.new_snapshot[path]

            diff_item = self._compare_entries(path, old_entry, new_entry)
            if diff_item:
                self.differences.append(diff_item)

        # Sort by path for consistent ordering
        self.differences.sort(key=lambda d: d.path)
        self._computed = True

        return self.differences

    def _compare_entries(self, path: str, old_entry: ScanEntry, new_entry: ScanEntry) -> Optional[DiffItem]:
        """Compare two entries and return diff item if different."""
        changes = []

        # Size change
        size_delta = new_entry.size - old_entry.size
        if size_delta != 0:
            changes.append("size")

        # Modification time change (with some tolerance for filesystem precision)
        mtime_changed = abs(new_entry.mtime - old_entry.mtime) > 1.0
        if mtime_changed:
            changes.append("mtime")

        # Type change (file <-> directory)
        if old_entry.is_dir != new_entry.is_dir:
            return DiffItem(
                diff_type=DiffType.MODIFIED,
                path=path,
                old_entry=old_entry,
                new_entry=new_entry,
                size_delta=size_delta,
                mtime_changed=mtime_changed
            )

        # For directories, check if total size changed significantly
        if old_entry.is_dir and abs((new_entry.total_size or 0) - (old_entry.total_size or 0)) > 1024:  # 1KB tolerance
            return DiffItem(
                diff_type=DiffType.SIZE_CHANGED,
                path=path,
                old_entry=old_entry,
                new_entry=new_entry,
                size_delta=(new_entry.total_size or 0) - (old_entry.total_size or 0),
                mtime_changed=mtime_changed
            )

        # For files, any size or mtime change is significant
        if not old_entry.is_dir and changes:
            return DiffItem(
                diff_type=DiffType.MODIFIED,
                path=path,
                old_entry=old_entry,
                new_entry=new_entry,
                size_delta=size_delta,
                mtime_changed=mtime_changed
            )

        return None

    def get_summary(self) -> Dict[str, int]:
        """Get summary of changes by type."""
        if not self._computed:
            self.compute()

        summary = {
            'added': 0,
            'removed': 0,
            'modified': 0,
            'size_changed': 0,
            'moved': 0,
            'total_size_delta': 0
        }

        for diff in self.differences:
            summary[diff.diff_type.value] += 1
            if hasattr(diff, 'size_delta'):
                summary['total_size_delta'] += diff.size_delta

        return summary

    def filter_by_type(self, diff_types: Set[DiffType]) -> List[DiffItem]:
        """Filter differences by type."""
        if not self._computed:
            self.compute()

        return [d for d in self.differences if d.diff_type in diff_types]

    def filter_by_path(self, path_pattern: str) -> List[DiffItem]:
        """Filter differences by path pattern."""
        if not self._computed:
            self.compute()

        return [d for d in self.differences if path_pattern in d.path]


class DirectoryDiff:
    """Computes differences between two directories (without full snapshots)."""

    def __init__(self, dir1: str, dir2: str):
        """
        Initialize directory diff.

        Args:
            dir1: First directory path
            dir2: Second directory path
        """
        self.dir1 = os.path.abspath(dir1)
        self.dir2 = os.path.abspath(dir2)

    def compute_quick_diff(self) -> List[DiffItem]:
        """
        Compute a quick diff by comparing directory trees.
        This is faster than full snapshots but less detailed.
        """
        differences = []

        # Get all files in both directories
        files1 = self._get_all_files(self.dir1)
        files2 = self._get_all_files(self.dir2)

        # Convert to relative paths for comparison
        rel_files1 = {os.path.relpath(f, self.dir1): f for f in files1}
        rel_files2 = {os.path.relpath(f, self.dir2): f for f in files2}

        # Find added and removed
        added_rel = set(rel_files2.keys()) - set(rel_files1.keys())
        removed_rel = set(rel_files1.keys()) - set(rel_files2.keys())
        common_rel = set(rel_files1.keys()) & set(rel_files2.keys())

        # Process added files
        for rel_path in added_rel:
            abs_path = rel_files2[rel_path]
            try:
                stat_info = os.stat(abs_path)
                entry = ScanEntry(
                    path=abs_path,
                    is_dir=os.path.isdir(abs_path),
                    size=stat_info.st_size,
                    mtime=stat_info.st_mtime,
                    flags=None  # Not analyzed in quick diff
                )
                differences.append(DiffItem(
                    diff_type=DiffType.ADDED,
                    path=rel_path,
                    new_entry=entry
                ))
            except OSError:
                continue

        # Process removed files
        for rel_path in removed_rel:
            abs_path = rel_files1[rel_path]
            try:
                stat_info = os.stat(abs_path)
                entry = ScanEntry(
                    path=abs_path,
                    is_dir=os.path.isdir(abs_path),
                    size=stat_info.st_size,
                    mtime=stat_info.st_mtime,
                    flags=None
                )
                differences.append(DiffItem(
                    diff_type=DiffType.REMOVED,
                    path=rel_path,
                    old_entry=entry
                ))
            except OSError:
                continue

        # Process modified files
        for rel_path in common_rel:
            abs_path1 = rel_files1[rel_path]
            abs_path2 = rel_files2[rel_path]

            try:
                stat1 = os.stat(abs_path1)
                stat2 = os.stat(abs_path2)

                if stat1.st_size != stat2.st_size or abs(stat1.st_mtime - stat2.st_mtime) > 1.0:
                    entry1 = ScanEntry(
                        path=abs_path1,
                        is_dir=os.path.isdir(abs_path1),
                        size=stat1.st_size,
                        mtime=stat1.st_mtime,
                        flags=None
                    )
                    entry2 = ScanEntry(
                        path=abs_path2,
                        is_dir=os.path.isdir(abs_path2),
                        size=stat2.st_size,
                        mtime=stat2.st_mtime,
                        flags=None
                    )

                    differences.append(DiffItem(
                        diff_type=DiffType.MODIFIED,
                        path=rel_path,
                        old_entry=entry1,
                        new_entry=entry2,
                        size_delta=stat2.st_size - stat1.st_size,
                        mtime_changed=abs(stat1.st_mtime - stat2.st_mtime) > 1.0
                    ))

            except OSError:
                continue

        return sorted(differences, key=lambda d: d.path)

    def _get_all_files(self, root_dir: str) -> List[str]:
        """Get all files recursively from a directory."""
        files = []
        try:
            for dirpath, dirnames, filenames in os.walk(root_dir):
                for filename in filenames:
                    files.append(os.path.join(dirpath, filename))
                for dirname in dirnames:
                    files.append(os.path.join(dirpath, dirname))
        except OSError:
            pass
        return files
