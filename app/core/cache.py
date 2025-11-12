"""
SQLite-based caching system for scan snapshots and metadata.
"""

import sqlite3
import json
import hashlib
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from pathlib import Path

from core.scanner import ScanEntry


class SnapshotCache:
    """Manages scan snapshots in SQLite database."""

    def __init__(self, db_path: str = "space_saver_cache.db"):
        """
        Initialize cache.

        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Initialize database schema."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    root_path TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    rules_hash TEXT,
                    platform TEXT,
                    total_files INTEGER DEFAULT 0,
                    total_dirs INTEGER DEFAULT 0,
                    total_size INTEGER DEFAULT 0
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    snapshot_id INTEGER NOT NULL,
                    path TEXT NOT NULL,
                    is_dir BOOLEAN NOT NULL,
                    size INTEGER NOT NULL,
                    mtime REAL NOT NULL,
                    flags TEXT,  -- JSON
                    FOREIGN KEY (snapshot_id) REFERENCES snapshots (id) ON DELETE CASCADE
                )
            """)

            # Create indexes for performance
            conn.execute("CREATE INDEX IF NOT EXISTS idx_snapshot_path ON snapshots(root_path)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_snapshot_created ON snapshots(created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_entry_snapshot ON entries(snapshot_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_entry_path ON entries(path)")

    def save_snapshot(self,
                     root_path: str,
                     entries: Dict[str, ScanEntry],
                     rules_hash: Optional[str] = None) -> int:
        """
        Save a scan snapshot.

        Args:
            root_path: Root path that was scanned
            entries: Dictionary of path -> ScanEntry
            rules_hash: Hash of include/exclude rules

        Returns:
            Snapshot ID
        """
        platform = "windows"  # Could be detected dynamically
        created_at = datetime.now().isoformat()

        # Calculate totals
        total_files = sum(1 for e in entries.values() if not e.is_dir)
        total_dirs = sum(1 for e in entries.values() if e.is_dir)
        total_size = sum(e.total_size or e.size for e in entries.values())

        with sqlite3.connect(self.db_path) as conn:
            # Insert snapshot
            cursor = conn.execute("""
                INSERT INTO snapshots (root_path, created_at, rules_hash, platform,
                                     total_files, total_dirs, total_size)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (root_path, created_at, rules_hash, platform,
                  total_files, total_dirs, total_size))

            snapshot_id = cursor.lastrowid

            # Insert entries in batches
            batch_size = 1000
            entry_data = []

            for path, entry in entries.items():
                flags_json = json.dumps(entry.flags.to_dict()) if entry.flags else None
                entry_data.append((
                    snapshot_id, path, entry.is_dir, entry.size,
                    entry.mtime, flags_json
                ))

                if len(entry_data) >= batch_size:
                    conn.executemany("""
                        INSERT INTO entries (snapshot_id, path, is_dir, size, mtime, flags)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, entry_data)
                    entry_data = []

            # Insert remaining entries
            if entry_data:
                conn.executemany("""
                    INSERT INTO entries (snapshot_id, path, is_dir, size, mtime, flags)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, entry_data)

            conn.commit()

        return snapshot_id

    def load_snapshot(self, snapshot_id: int) -> Optional[Tuple[Dict, Dict]]:
        """
        Load a snapshot by ID.

        Returns:
            Tuple of (snapshot_info, entries_dict) or None if not found
        """
        with sqlite3.connect(self.db_path) as conn:
            # Load snapshot info
            snapshot_row = conn.execute("""
                SELECT id, root_path, created_at, rules_hash, platform,
                       total_files, total_dirs, total_size
                FROM snapshots WHERE id = ?
            """, (snapshot_id,)).fetchone()

            if not snapshot_row:
                return None

            snapshot_info = {
                'id': snapshot_row[0],
                'root_path': snapshot_row[1],
                'created_at': snapshot_row[2],
                'rules_hash': snapshot_row[3],
                'platform': snapshot_row[4],
                'total_files': snapshot_row[5],
                'total_dirs': snapshot_row[6],
                'total_size': snapshot_row[7]
            }

            # Load entries
            entries = {}
            for row in conn.execute("""
                SELECT path, is_dir, size, mtime, flags
                FROM entries WHERE snapshot_id = ?
                ORDER BY path
            """, (snapshot_id,)):
                path, is_dir, size, mtime, flags_json = row

                # Reconstruct ScanEntry
                from core.metadata import FileFlags
                flags = None
                if flags_json:
                    try:
                        flags = FileFlags.from_dict(json.loads(flags_json))
                    except json.JSONDecodeError:
                        flags = FileFlags()

                entry = ScanEntry(
                    path=path,
                    is_dir=bool(is_dir),
                    size=size,
                    mtime=mtime,
                    flags=flags
                )

                entries[path] = entry

        return snapshot_info, entries

    def list_snapshots(self, root_path: Optional[str] = None) -> List[Dict]:
        """
        List all snapshots, optionally filtered by root path.

        Args:
            root_path: Filter by root path

        Returns:
            List of snapshot info dictionaries
        """
        with sqlite3.connect(self.db_path) as conn:
            if root_path:
                rows = conn.execute("""
                    SELECT id, root_path, created_at, rules_hash, platform,
                           total_files, total_dirs, total_size
                    FROM snapshots
                    WHERE root_path = ?
                    ORDER BY created_at DESC
                """, (root_path,))
            else:
                rows = conn.execute("""
                    SELECT id, root_path, created_at, rules_hash, platform,
                           total_files, total_dirs, total_size
                    FROM snapshots
                    ORDER BY created_at DESC
                """)

            snapshots = []
            for row in rows:
                snapshots.append({
                    'id': row[0],
                    'root_path': row[1],
                    'created_at': row[2],
                    'rules_hash': row[3],
                    'platform': row[4],
                    'total_files': row[5],
                    'total_dirs': row[6],
                    'total_size': row[7]
                })

        return snapshots

    def delete_snapshot(self, snapshot_id: int) -> bool:
        """
        Delete a snapshot.

        Args:
            snapshot_id: ID of snapshot to delete

        Returns:
            True if deleted, False if not found
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("DELETE FROM snapshots WHERE id = ?", (snapshot_id,))
            conn.commit()
            return cursor.rowcount > 0

    def get_rules_hash(self, include_text: str, exclude_text: str) -> str:
        """
        Generate hash for include/exclude rules.

        Args:
            include_text: Include patterns text
            exclude_text: Exclude patterns text

        Returns:
            SHA256 hash of the rules
        """
        rules_text = f"{include_text}\n---\n{exclude_text}"
        return hashlib.sha256(rules_text.encode('utf-8')).hexdigest()

    def cleanup_old_snapshots(self, keep_count: int = 10):
        """
        Clean up old snapshots, keeping only the most recent ones per root path.

        Args:
            keep_count: Number of snapshots to keep per root path
        """
        with sqlite3.connect(self.db_path) as conn:
            # Get root paths
            root_paths = conn.execute("SELECT DISTINCT root_path FROM snapshots").fetchall()

            for (root_path,) in root_paths:
                # Get snapshot IDs to delete (keep most recent N)
                rows = conn.execute("""
                    SELECT id FROM snapshots
                    WHERE root_path = ?
                    ORDER BY created_at DESC
                    OFFSET ?
                """, (root_path, keep_count))

                ids_to_delete = [row[0] for row in rows]

                if ids_to_delete:
                    conn.executemany("DELETE FROM snapshots WHERE id = ?", [(id,) for id in ids_to_delete])

            conn.commit()
