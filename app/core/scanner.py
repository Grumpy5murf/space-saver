"""
Fast file system scanner with metadata collection and filtering.
"""

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, List, Optional, Callable, Iterator
from pathlib import Path

from core.metadata import MetadataAnalyzer, FileFlags
from utils.patterns import IncludeExcludeFilter, normalize_path


@dataclass
class ScanEntry:
    """Represents a scanned file or directory entry."""
    path: str
    is_dir: bool
    size: int
    mtime: float
    flags: FileFlags
    children_count: int = 0  # For directories: number of items
    total_size: int = 0      # For directories: total size of all contents


class ScanProgress:
    """Tracks scanning progress."""

    def __init__(self):
        self.files_scanned = 0
        self.directories_scanned = 0
        self.total_size = 0
        self.errors = []
        self.is_complete = False
        self.start_time = time.time()
        self.end_time: Optional[float] = None

    @property
    def duration(self) -> float:
        """Get scan duration in seconds."""
        end = self.end_time or time.time()
        return end - self.start_time

    @property
    def scan_rate(self) -> float:
        """Get scan rate in files/second."""
        if self.duration == 0:
            return 0
        return self.files_scanned / self.duration


class FileScanner:
    """Fast file system scanner with metadata collection."""

    def __init__(self,
                 max_workers: int = 8,
                 follow_symlinks: bool = False,
                 collect_hashes: bool = False,
                 deep_scan_metadata: bool = False):
        """
        Initialize scanner.

        Args:
            max_workers: Maximum worker threads for parallel processing
            follow_symlinks: Whether to follow symbolic links
            collect_hashes: Whether to compute file hashes (expensive)
            deep_scan_metadata: Whether to perform expensive metadata analysis (ADS, entropy, etc.)
        """
        self.max_workers = max_workers
        self.follow_symlinks = follow_symlinks
        self.collect_hashes = collect_hashes
        self.deep_scan_metadata = deep_scan_metadata
        self.metadata_analyzer = MetadataAnalyzer()
        self._stop_event = threading.Event()

    def scan(self,
             root_path: str,
             filter_rules: Optional[IncludeExcludeFilter] = None,
             progress_callback: Optional[Callable[[ScanProgress], None]] = None) -> Dict[str, ScanEntry]:
        """
        Scan directory tree and return results.

        Args:
            root_path: Root directory to scan
            filter_rules: Include/exclude filter rules
            progress_callback: Callback for progress updates

        Returns:
            Dictionary mapping paths to ScanEntry objects
        """
        self._stop_event.clear()
        progress = ScanProgress()
        results = {}

        root_path = os.path.abspath(root_path)

        try:
            # First pass: collect all entries
            all_entries = self._collect_entries(root_path, filter_rules, progress, progress_callback)

            # Second pass: aggregate directory sizes
            results = self._aggregate_sizes(all_entries, root_path, progress, progress_callback)

        except Exception as e:
            progress.errors.append(f"Scan failed: {str(e)}")
        finally:
            progress.is_complete = True
            progress.end_time = time.time()
            if progress_callback:
                progress_callback(progress)

        return results

    def stop(self):
        """Stop the current scan operation."""
        self._stop_event.set()

    def _collect_entries(self,
                        root_path: str,
                        filter_rules: Optional[IncludeExcludeFilter],
                        progress: ScanProgress,
                        progress_callback: Optional[Callable]) -> Dict[str, ScanEntry]:
        """Collect all file entries with metadata."""
        entries = {}

        def scan_directory(dir_path: str) -> List[ScanEntry]:
            """Scan a single directory."""
            if self._stop_event.is_set():
                return []

            dir_entries = []
            try:
                with os.scandir(dir_path) as it:
                    for entry in it:
                        if self._stop_event.is_set():
                            break

                        # Skip symlinks if not following
                        if not self.follow_symlinks and entry.is_symlink():
                            continue

                        # Get full path (ensure absolute)
                        full_path = os.path.abspath(entry.path)

                        # Apply filters
                        rel_path = normalize_path(full_path, root_path)
                        if filter_rules and not filter_rules.should_include(rel_path):
                            continue

                        try:
                            # Get stat info
                            stat_info = entry.stat(follow_symlinks=self.follow_symlinks)

                            # Analyze metadata and flags
                            flags = self.metadata_analyzer.analyze_file(full_path, stat_info, self.deep_scan_metadata)

                            # Create entry
                            scan_entry = ScanEntry(
                                path=full_path,
                                is_dir=entry.is_dir(),
                                size=stat_info.st_size,
                                mtime=stat_info.st_mtime,
                                flags=flags
                            )

                            dir_entries.append(scan_entry)

                            # Update progress
                            if entry.is_dir():
                                progress.directories_scanned += 1
                            else:
                                progress.files_scanned += 1
                                progress.total_size += stat_info.st_size

                        except (OSError, PermissionError) as e:
                            progress.errors.append(f"Error accessing {full_path}: {str(e)}")
                            continue

            except (OSError, PermissionError) as e:
                progress.errors.append(f"Error scanning directory {dir_path}: {str(e)}")

            return dir_entries

        # Start with root directory
        root_entries = scan_directory(root_path)
        for entry in root_entries:
            entries[entry.path] = entry

        # Recursively scan subdirectories
        dirs_to_scan = [e.path for e in root_entries if e.is_dir]

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_dir = {executor.submit(scan_directory, d): d for d in dirs_to_scan}

            while future_to_dir and not self._stop_event.is_set():
                # Check for completed scans
                for future in as_completed(future_to_dir):
                    dir_path = future_to_dir[future]
                    del future_to_dir[future]

                    try:
                        dir_entries = future.result()
                        for entry in dir_entries:
                            entries[entry.path] = entry

                        # Add subdirectories to scan queue
                        subdirs = [e.path for e in dir_entries if e.is_dir]
                        for subdir in subdirs:
                            if not self._stop_event.is_set():
                                future_to_dir[executor.submit(scan_directory, subdir)] = subdir

                    except Exception as e:
                        progress.errors.append(f"Error processing {dir_path}: {str(e)}")

                # Update progress less frequently for better performance
                if progress_callback and (len(entries) % 500 == 0):
                    progress_callback(progress)

        # Final progress update
        if progress_callback:
            progress_callback(progress)

        return entries

    def _aggregate_sizes(self,
                        entries: Dict[str, ScanEntry],
                        root_path: str,
                        progress: ScanProgress,
                        progress_callback: Optional[Callable]) -> Dict[str, ScanEntry]:
        """Aggregate sizes for directories using O(n) algorithm."""
        # Build parent-child relationships for O(n) aggregation
        children_map = {}  # parent_path -> list of child entries

        # Group children by parent
        for entry in entries.values():
            parent_path = str(Path(entry.path).parent)
            if parent_path not in children_map:
                children_map[parent_path] = []
            children_map[parent_path].append(entry)

        # Sort paths by depth (deepest first) for bottom-up aggregation
        sorted_paths = sorted(entries.keys(), key=lambda p: len(Path(p).parts), reverse=True)

        for path in sorted_paths:
            if self._stop_event.is_set():
                break

            entry = entries[path]
            if not entry.is_dir:
                continue

            # Get direct children
            direct_children = children_map.get(path, [])

            # Calculate directory totals
            total_size = entry.size  # Directory itself has some size
            children_count = 0

            for child_entry in direct_children:
                total_size += child_entry.total_size or child_entry.size
                children_count += 1
                if child_entry.is_dir:
                    children_count += child_entry.children_count

            entry.total_size = total_size
            entry.children_count = children_count

        return entries
