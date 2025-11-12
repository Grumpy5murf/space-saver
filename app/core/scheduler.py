"""
Backup scheduler using APScheduler for creating and managing scheduled backup jobs.
"""

import os
import sqlite3
import logging
from datetime import datetime
from typing import Dict, List, Optional, Callable
from enum import Enum

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.job import Job

from core.backup import BackupEngine, BackupMode
from utils.patterns import IncludeExcludeFilter


class ScheduleFrequency(Enum):
    """Schedule frequency options."""
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    CUSTOM = "custom"


class BackupScheduler:
    """Manages scheduled backup jobs."""
    
    def __init__(self, db_path: str = "backup_schedules.db"):
        """
        Initialize backup scheduler.
        
        Args:
            db_path: Path to SQLite database for storing schedules
        """
        self.db_path = db_path
        self.scheduler = BackgroundScheduler()
        self.backup_engine = BackupEngine()
        self._init_db()
        self._load_schedules()
        
    def _init_db(self):
        """Initialize database schema."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    dest_path TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    frequency TEXT NOT NULL,
                    time_of_day TEXT,
                    day_of_week INTEGER,
                    day_of_month INTEGER,
                    include_patterns TEXT,
                    exclude_patterns TEXT,
                    remove_extraneous BOOLEAN DEFAULT 0,
                    enabled BOOLEAN DEFAULT 1,
                    last_run TEXT,
                    last_status TEXT,
                    created_at TEXT NOT NULL
                )
            """)
            
            conn.execute("""
                CREATE TABLE IF NOT EXISTS schedule_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    schedule_id INTEGER NOT NULL,
                    run_time TEXT NOT NULL,
                    status TEXT NOT NULL,
                    message TEXT,
                    files_copied INTEGER DEFAULT 0,
                    FOREIGN KEY (schedule_id) REFERENCES schedules (id) ON DELETE CASCADE
                )
            """)
            
    def start(self):
        """Start the scheduler."""
        if not self.scheduler.running:
            self.scheduler.start()
            logging.info("Backup scheduler started")
            
    def shutdown(self):
        """Shutdown the scheduler."""
        if self.scheduler.running:
            self.scheduler.shutdown()
            logging.info("Backup scheduler stopped")
            
    def create_schedule(self,
                       name: str,
                       source_path: str,
                       dest_path: str,
                       mode: BackupMode,
                       frequency: ScheduleFrequency,
                       time_of_day: str = "02:00",
                       day_of_week: Optional[int] = None,
                       day_of_month: Optional[int] = None,
                       include_patterns: Optional[str] = None,
                       exclude_patterns: Optional[str] = None,
                       remove_extraneous: bool = False) -> int:
        """
        Create a new backup schedule.
        
        Args:
            name: Schedule name
            source_path: Source directory
            dest_path: Destination directory
            mode: Backup mode
            frequency: Schedule frequency
            time_of_day: Time to run (HH:MM format)
            day_of_week: Day of week for weekly (0=Monday, 6=Sunday)
            day_of_month: Day of month for monthly
            include_patterns: Include patterns (newline separated)
            exclude_patterns: Exclude patterns (newline separated)
            remove_extraneous: Whether to remove extra files in mirror mode
            
        Returns:
            Schedule ID
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                INSERT INTO schedules (
                    name, source_path, dest_path, mode, frequency,
                    time_of_day, day_of_week, day_of_month,
                    include_patterns, exclude_patterns, remove_extraneous,
                    enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                name, source_path, dest_path, mode.value, frequency.value,
                time_of_day, day_of_week, day_of_month,
                include_patterns, exclude_patterns, remove_extraneous,
                True, datetime.now().isoformat()
            ))
            
            schedule_id = cursor.lastrowid
            conn.commit()
            
        # Add job to scheduler
        self._add_job(schedule_id)
        
        logging.info(f"Created backup schedule: {name} (ID: {schedule_id})")
        return schedule_id
        
    def update_schedule(self, schedule_id: int, **kwargs):
        """Update an existing schedule."""
        # Build update query
        update_fields = []
        values = []
        
        for key, value in kwargs.items():
            if key == 'mode' and isinstance(value, BackupMode):
                value = value.value
            elif key == 'frequency' and isinstance(value, ScheduleFrequency):
                value = value.value
                
            update_fields.append(f"{key} = ?")
            values.append(value)
            
        values.append(schedule_id)
        
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                f"UPDATE schedules SET {', '.join(update_fields)} WHERE id = ?",
                values
            )
            conn.commit()
            
        # Reschedule job
        self.scheduler.remove_job(f"backup_{schedule_id}")
        self._add_job(schedule_id)
        
        logging.info(f"Updated backup schedule ID: {schedule_id}")
        
    def delete_schedule(self, schedule_id: int):
        """Delete a schedule."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
            conn.commit()
            
        # Remove job from scheduler
        try:
            self.scheduler.remove_job(f"backup_{schedule_id}")
        except:
            pass
            
        logging.info(f"Deleted backup schedule ID: {schedule_id}")
        
    def get_schedule(self, schedule_id: int) -> Optional[Dict]:
        """Get schedule by ID."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
            
        if row:
            return dict(row)
        return None
        
    def list_schedules(self) -> List[Dict]:
        """List all schedules."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM schedules ORDER BY name").fetchall()
            
        return [dict(row) for row in rows]
        
    def get_schedule_history(self, schedule_id: int, limit: int = 10) -> List[Dict]:
        """Get execution history for a schedule."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM schedule_history
                WHERE schedule_id = ?
                ORDER BY run_time DESC
                LIMIT ?
            """, (schedule_id, limit)).fetchall()
            
        return [dict(row) for row in rows]
        
    def _load_schedules(self):
        """Load all enabled schedules into the scheduler."""
        schedules = self.list_schedules()
        
        for schedule in schedules:
            if schedule['enabled']:
                self._add_job(schedule['id'])
                
    def _add_job(self, schedule_id: int):
        """Add a job to the scheduler."""
        schedule = self.get_schedule(schedule_id)
        if not schedule or not schedule['enabled']:
            return
            
        # Parse time
        hour, minute = map(int, schedule['time_of_day'].split(':'))
        
        # Create trigger based on frequency
        frequency = ScheduleFrequency(schedule['frequency'])
        
        if frequency == ScheduleFrequency.DAILY:
            trigger = CronTrigger(hour=hour, minute=minute)
        elif frequency == ScheduleFrequency.WEEKLY:
            day_of_week = schedule['day_of_week'] or 0
            trigger = CronTrigger(day_of_week=day_of_week, hour=hour, minute=minute)
        elif frequency == ScheduleFrequency.MONTHLY:
            day = schedule['day_of_month'] or 1
            trigger = CronTrigger(day=day, hour=hour, minute=minute)
        else:
            # Custom - use daily as default
            trigger = CronTrigger(hour=hour, minute=minute)
            
        # Add job
        self.scheduler.add_job(
            self._execute_backup,
            trigger=trigger,
            id=f"backup_{schedule_id}",
            args=[schedule_id],
            replace_existing=True
        )
        
    def _execute_backup(self, schedule_id: int):
        """Execute a scheduled backup."""
        schedule = self.get_schedule(schedule_id)
        if not schedule:
            return
            
        logging.info(f"Executing scheduled backup: {schedule['name']} (ID: {schedule_id})")
        
        try:
            # Prepare filter rules
            filter_rules = None
            if schedule['include_patterns'] or schedule['exclude_patterns']:
                filter_rules = IncludeExcludeFilter(
                    include_patterns=schedule['include_patterns'].split('\n') if schedule['include_patterns'] else None,
                    exclude_patterns=schedule['exclude_patterns'].split('\n') if schedule['exclude_patterns'] else None
                )
                
            # Get mode
            mode = BackupMode(schedule['mode'])
            
            # Create preview
            preview = self.backup_engine.create_preview(
                schedule['source_path'],
                schedule['dest_path'],
                mode,
                filter_rules,
                schedule['remove_extraneous']
            )
            
            # Execute backup
            results = self.backup_engine.execute_backup(preview, dry_run=False)
            
            # Record success
            files_copied = len(results['successful'])
            self._record_run(schedule_id, "success", f"Completed: {files_copied} files processed", files_copied)
            
            # Update last run
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    UPDATE schedules
                    SET last_run = ?, last_status = ?
                    WHERE id = ?
                """, (datetime.now().isoformat(), "success", schedule_id))
                conn.commit()
                
            logging.info(f"Scheduled backup completed: {schedule['name']}")
            
        except Exception as e:
            error_msg = str(e)
            logging.error(f"Scheduled backup failed: {schedule['name']}: {error_msg}")
            
            self._record_run(schedule_id, "failed", error_msg, 0)
            
            # Update last run
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    UPDATE schedules
                    SET last_run = ?, last_status = ?
                    WHERE id = ?
                """, (datetime.now().isoformat(), "failed", schedule_id))
                conn.commit()
                
    def _record_run(self, schedule_id: int, status: str, message: str, files_copied: int = 0):
        """Record a backup run in history."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT INTO schedule_history (schedule_id, run_time, status, message, files_copied)
                VALUES (?, ?, ?, ?, ?)
            """, (schedule_id, datetime.now().isoformat(), status, message, files_copied))
            conn.commit()

