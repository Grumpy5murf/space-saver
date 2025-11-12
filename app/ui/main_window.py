"""
Main window UI for Space Saver application.
"""

import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QSplitter,
    QTreeView, QTextEdit, QLineEdit, QPushButton, QLabel, QStatusBar,
    QProgressBar, QGroupBox, QCheckBox, QComboBox, QTabWidget, QTableWidget,
    QTableWidgetItem, QHeaderView, QMessageBox, QFileDialog, QMenu, QMenuBar,
    QToolBar, QSystemTrayIcon, QDialog, QDialogButtonBox, QPlainTextEdit,
    QDockWidget
)
from PySide6.QtCore import Qt, QThread, Signal, QTimer, QSize, QSettings
from PySide6.QtGui import QAction, QIcon, QFont, QKeySequence

try:
    import send2trash
    HAS_SEND2TRASH = True
except ImportError:
    HAS_SEND2TRASH = False

from ui.models import ScanTreeModel
from ui.log_panel import LogPanel
from ui.visualizations import StorageVisualizationWidget
from core.scanner import FileScanner, ScanProgress, ScanEntry
from core.cache import SnapshotCache
from core.diff import SnapshotDiff
from core.defender import WindowsDefender, DefenderStatus
from core.backup import BackupEngine, BackupMode, BackupPreview
from core.cleanup import AppDataCleanup, AppDataScope, CleanupItem, SystemStorageAnalyzer
from core.metadata import RiskLevel
from core.exporters import DataExporter
from core.scheduler import BackupScheduler, ScheduleFrequency
from utils.patterns import IncludeExcludeFilter

import logging


class ScanWorker(QThread):
    """Worker thread for scanning operations."""

    progress_updated = Signal(ScanProgress)
    scan_completed = Signal(dict)  # scan results
    scan_error = Signal(str)

    def __init__(self, scanner: FileScanner, root_path: str, filter_rules: Optional[IncludeExcludeFilter]):
        super().__init__()
        self.scanner = scanner
        self.root_path = root_path
        self.filter_rules = filter_rules

    def run(self):
        """Run the scan in background thread."""
        try:
            results = self.scanner.scan(
                self.root_path,
                self.filter_rules,
                self.progress_updated.emit
            )
            self.scan_completed.emit(results)
        except Exception as e:
            self.scan_error.emit(str(e))


class MainWindow(QMainWindow):
    """Main application window."""

    def __init__(self):
        super().__init__()
        self.scanner = FileScanner()
        self.cache = SnapshotCache()
        self.backup_engine = BackupEngine()
        self.cleanup_engine = AppDataCleanup()
        self.backup_scheduler = BackupScheduler()
        self.current_results: Dict[str, ScanEntry] = {}
        self.current_snapshot_id: Optional[int] = None
        self.current_backup_preview: Optional[BackupPreview] = None

        # Initialize settings
        self.settings = QSettings("Space Saver", "Space Saver")

        self.setup_ui()
        self.setup_logging_panel()
        self.setup_connections()
        self.setup_shortcuts()

        # Load window state and preferences
        self.restore_window_state()
        self.restore_preferences()
        
        # Start backup scheduler
        self.backup_scheduler.start()
        
        # Log startup
        logging.info("Space Saver application started")

    def setup_ui(self):
        """Setup the main UI components."""
        self.setWindowTitle("Space Saver")
        self.setMinimumSize(1000, 700)
        self.resize(1400, 900)

        # Create central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        # Main layout
        main_layout = QHBoxLayout(central_widget)

        # Create sidebar
        self.setup_sidebar()

        # Create main content area
        self.setup_main_content()

        # Add splitter
        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(self.sidebar_widget)
        splitter.addWidget(self.main_content)
        splitter.setSizes([300, 1100])
        main_layout.addWidget(splitter)

        # Setup menu and toolbar
        self.setup_menu_bar()
        self.setup_tool_bar()

        # Status bar
        self.setup_status_bar()
        
    def setup_logging_panel(self):
        """Setup the logging dock widget."""
        # Create dock widget
        self.log_dock = QDockWidget("Activity Log", self)
        self.log_dock.setAllowedAreas(Qt.BottomDockWidgetArea | Qt.RightDockWidgetArea)
        
        # Create log panel
        self.log_panel = LogPanel()
        self.log_dock.setWidget(self.log_panel)
        
        # Add to main window
        self.addDockWidget(Qt.BottomDockWidgetArea, self.log_dock)
        
        # Initially hide the dock
        self.log_dock.hide()

    def setup_sidebar(self):
        """Setup the left sidebar with scan controls."""
        self.sidebar_widget = QWidget()
        sidebar_layout = QVBoxLayout(self.sidebar_widget)

        # Scan settings group
        scan_group = QGroupBox("Scan Settings")
        scan_layout = QVBoxLayout(scan_group)

        # Root directory selection
        dir_layout = QHBoxLayout()
        self.root_path_edit = QLineEdit()
        self.root_path_edit.setPlaceholderText("Select directory to scan...")
        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self.browse_root_directory)
        dir_layout.addWidget(self.root_path_edit)
        dir_layout.addWidget(browse_btn)
        scan_layout.addLayout(dir_layout)

        # Include/exclude patterns
        patterns_group = QGroupBox("Include/Exclude Patterns")
        patterns_layout = QVBoxLayout(patterns_group)

        # Include patterns
        include_label = QLabel("Include patterns (one per line):")
        self.include_text = QPlainTextEdit()
        self.include_text.setMaximumHeight(100)
        self.include_text.setPlaceholderText("*.doc\n*.pdf\nimages/*")
        patterns_layout.addWidget(include_label)
        patterns_layout.addWidget(self.include_text)

        # Exclude patterns
        exclude_label = QLabel("Exclude patterns (one per line):")
        self.exclude_text = QPlainTextEdit()
        self.exclude_text.setMaximumHeight(100)
        self.exclude_text.setPlaceholderText("*.tmp\ncache/*\n*.log")
        patterns_layout.addWidget(exclude_label)
        patterns_layout.addWidget(self.exclude_text)

        # Pattern mode
        mode_layout = QHBoxLayout()
        mode_layout.addWidget(QLabel("Mode:"))
        self.pattern_mode_combo = QComboBox()
        self.pattern_mode_combo.addItems(["Exclude", "Include"])
        mode_layout.addWidget(self.pattern_mode_combo)
        patterns_layout.addLayout(mode_layout)

        scan_layout.addWidget(patterns_group)

        # Scan options
        options_group = QGroupBox("Options")
        options_layout = QVBoxLayout(options_group)

        self.follow_symlinks_check = QCheckBox("Follow symbolic links")
        self.compute_hashes_check = QCheckBox("Compute file hashes")
        self.compute_hashes_check.setToolTip("Slower but enables better duplicate detection")
        self.compute_entropy_check = QCheckBox("Compute entropy (executables)")
        self.compute_entropy_check.setToolTip("Calculate entropy for suspicious file detection (slower)")
        self.deep_scan_check = QCheckBox("Deep metadata scan")
        self.deep_scan_check.setToolTip("Perform thorough security analysis (ADS, macro detection, etc.) - much slower")

        options_layout.addWidget(self.follow_symlinks_check)
        options_layout.addWidget(self.compute_hashes_check)
        options_layout.addWidget(self.compute_entropy_check)
        options_layout.addWidget(self.deep_scan_check)

        scan_layout.addWidget(options_group)

        # Scan button
        self.scan_button = QPushButton("Start Scan")
        self.scan_button.setMinimumHeight(40)
        self.scan_button.clicked.connect(self.start_scan)
        scan_layout.addWidget(self.scan_button)

        sidebar_layout.addWidget(scan_group)

        # Spacer
        sidebar_layout.addStretch()

    def setup_main_content(self):
        """Setup the main content area with results and tabs."""
        self.main_content = QWidget()
        main_layout = QVBoxLayout(self.main_content)

        # Create tab widget
        self.tab_widget = QTabWidget()

        # Results tab
        self.setup_results_tab()
        
        # Visualization tab
        self.setup_visualization_tab()

        # Snapshots tab
        self.setup_snapshots_tab()

        # Compare tab
        self.setup_compare_tab()

        # Backup tab
        self.setup_backup_tab()

        # Windows Cleanup tab
        self.setup_windows_cleanup_tab()

        main_layout.addWidget(self.tab_widget)

        # Details panel (bottom)
        self.setup_details_panel()
        main_layout.addWidget(self.details_widget)

    def setup_results_tab(self):
        """Setup the scan results tab."""
        results_widget = QWidget()
        results_layout = QVBoxLayout(results_widget)

        # Results tree view
        self.results_tree = QTreeView()
        self.results_model = ScanTreeModel()
        self.results_tree.setModel(self.results_model)
        self.results_tree.setAlternatingRowColors(True)
        self.results_tree.setSortingEnabled(True)
        self.results_tree.sortByColumn(2, Qt.DescendingOrder)  # Sort by size descending

        # Set column widths
        header = self.results_tree.header()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(0, QHeaderView.Stretch)  # Name column
        self.results_tree.setColumnWidth(1, 80)   # Type
        self.results_tree.setColumnWidth(2, 100)  # Size
        self.results_tree.setColumnWidth(3, 60)   # Items
        self.results_tree.setColumnWidth(4, 120)  # Flags
        self.results_tree.setColumnWidth(5, 140)  # Modified

        results_layout.addWidget(self.results_tree)

        self.tab_widget.addTab(results_widget, "Scan Results")
        
    def setup_visualization_tab(self):
        """Setup the visualization tab."""
        self.visualization_widget = StorageVisualizationWidget()
        self.tab_widget.addTab(self.visualization_widget, "Visualizations")

    def setup_snapshots_tab(self):
        """Setup the snapshots management tab."""
        snapshots_widget = QWidget()
        snapshots_layout = QVBoxLayout(snapshots_widget)

        # Snapshots table
        self.snapshots_table = QTableWidget()
        self.snapshots_table.setColumnCount(6)
        self.snapshots_table.setHorizontalHeaderLabels([
            "ID", "Root Path", "Created", "Files", "Directories", "Total Size"
        ])
        self.snapshots_table.horizontalHeader().setStretchLastSection(True)
        self.snapshots_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.snapshots_table.setAlternatingRowColors(True)

        snapshots_layout.addWidget(self.snapshots_table)

        # Snapshot actions
        actions_layout = QHBoxLayout()

        load_btn = QPushButton("Load Snapshot")
        load_btn.clicked.connect(self.load_selected_snapshot)
        actions_layout.addWidget(load_btn)

        diff_btn = QPushButton("Compare Snapshots")
        diff_btn.clicked.connect(self.compare_snapshots)
        actions_layout.addWidget(diff_btn)

        delete_btn = QPushButton("Delete Snapshot")
        delete_btn.clicked.connect(self.delete_selected_snapshot)
        actions_layout.addWidget(delete_btn)

        actions_layout.addStretch()
        snapshots_layout.addLayout(actions_layout)

        self.tab_widget.addTab(snapshots_widget, "Snapshots")

    def setup_compare_tab(self):
        """Setup the directory comparison tab."""
        compare_widget = QWidget()
        compare_layout = QVBoxLayout(compare_widget)

        # Directory selection
        dirs_layout = QHBoxLayout()

        # Source directory
        source_layout = QVBoxLayout()
        source_layout.addWidget(QLabel("Source Directory:"))
        self.source_dir_edit = QLineEdit()
        source_browse = QPushButton("Browse...")
        source_browse.clicked.connect(lambda: self.browse_directory(self.source_dir_edit))
        source_layout.addWidget(self.source_dir_edit)
        source_layout.addWidget(source_browse)
        dirs_layout.addLayout(source_layout)

        # Destination directory
        dest_layout = QVBoxLayout()
        dest_layout.addWidget(QLabel("Destination Directory:"))
        self.dest_dir_edit = QLineEdit()
        dest_browse = QPushButton("Browse...")
        dest_browse.clicked.connect(lambda: self.browse_directory(self.dest_dir_edit))
        dest_layout.addWidget(self.dest_dir_edit)
        dest_layout.addWidget(dest_browse)
        dirs_layout.addLayout(dest_layout)

        compare_layout.addLayout(dirs_layout)

        # Compare button
        self.compare_button = QPushButton("Compare Directories")
        self.compare_button.clicked.connect(self.compare_directories)
        compare_layout.addWidget(self.compare_button)

        # Results area
        self.compare_results = QTextEdit()
        self.compare_results.setReadOnly(True)
        compare_layout.addWidget(self.compare_results)

        self.tab_widget.addTab(compare_widget, "Compare & Sync")

    def setup_details_panel(self):
        """Setup the bottom details panel."""
        self.details_widget = QWidget()
        self.details_widget.setMaximumHeight(200)
        details_layout = QVBoxLayout(self.details_widget)

        # Details label
        details_label = QLabel("Details:")
        details_layout.addWidget(details_label)

        # Details text area
        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setMaximumHeight(150)
        details_layout.addWidget(self.details_text)

        # Action buttons
        actions_layout = QHBoxLayout()

        self.delete_button = QPushButton("Delete to Recycle Bin")
        self.delete_button.clicked.connect(self.delete_selected_items)
        self.delete_button.setEnabled(False)
        actions_layout.addWidget(self.delete_button)

        self.permanent_delete_button = QPushButton("Permanently Delete")
        self.permanent_delete_button.clicked.connect(self.permanent_delete_selected_items)
        self.permanent_delete_button.setEnabled(False)
        actions_layout.addWidget(self.permanent_delete_button)

        self.scan_defender_button = QPushButton("Scan with Defender")
        self.scan_defender_button.clicked.connect(self.scan_selected_with_defender)
        self.scan_defender_button.setEnabled(False)
        actions_layout.addWidget(self.scan_defender_button)

        self.reveal_button = QPushButton("Reveal in Explorer")
        self.reveal_button.clicked.connect(self.reveal_selected_in_explorer)
        self.reveal_button.setEnabled(False)
        actions_layout.addWidget(self.reveal_button)

        actions_layout.addStretch()
        details_layout.addLayout(actions_layout)

    def setup_menu_bar(self):
        """Setup the menu bar."""
        menubar = self.menuBar()

        # File menu
        file_menu = menubar.addMenu("&File")

        new_scan_action = QAction("&New Scan", self)
        new_scan_action.triggered.connect(self.new_scan)
        file_menu.addAction(new_scan_action)

        file_menu.addSeparator()
        
        # Export submenu
        export_menu = file_menu.addMenu("&Export")
        
        export_csv_action = QAction("Export Results to &CSV", self)
        export_csv_action.triggered.connect(self.export_results_csv)
        export_menu.addAction(export_csv_action)
        
        export_json_action = QAction("Export Results to &JSON", self)
        export_json_action.triggered.connect(self.export_results_json)
        export_menu.addAction(export_json_action)
        
        file_menu.addSeparator()

        exit_action = QAction("E&xit", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        # View menu
        view_menu = menubar.addMenu("&View")

        refresh_action = QAction("&Refresh", self)
        refresh_action.triggered.connect(self.refresh_results)
        view_menu.addAction(refresh_action)
        
        view_menu.addSeparator()
        
        # Toggle log panel
        self.toggle_log_action = QAction("Show Activity &Log", self)
        self.toggle_log_action.setCheckable(True)
        self.toggle_log_action.triggered.connect(self.toggle_log_panel)
        view_menu.addAction(self.toggle_log_action)

        # Tools menu
        tools_menu = menubar.addMenu("&Tools")

        cleanup_action = QAction("&Cleanup Old Snapshots", self)
        cleanup_action.triggered.connect(self.cleanup_snapshots)
        tools_menu.addAction(cleanup_action)

    def setup_tool_bar(self):
        """Setup the toolbar."""
        toolbar = self.addToolBar("Main")
        toolbar.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)

        # Scan action
        scan_action = QAction("Scan", self)
        scan_action.triggered.connect(self.start_scan)
        toolbar.addAction(scan_action)

        toolbar.addSeparator()

        # View actions
        refresh_action = QAction("Refresh", self)
        refresh_action.triggered.connect(self.refresh_results)
        toolbar.addAction(refresh_action)
        
        toolbar.addSeparator()
        
        # Log toggle action
        log_toggle_action = QAction("Activity Log", self)
        log_toggle_action.setCheckable(True)
        log_toggle_action.triggered.connect(self.toggle_log_panel)
        toolbar.addAction(log_toggle_action)

    def setup_status_bar(self):
        """Setup the status bar."""
        self.status_bar = self.statusBar()

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setMinimumWidth(200)
        self.status_bar.addPermanentWidget(self.progress_bar)
        
        # File counter label
        self.file_counter_label = QLabel("")
        self.file_counter_label.setVisible(False)
        self.status_bar.addPermanentWidget(self.file_counter_label)
        
        # Scan rate label
        self.scan_rate_label = QLabel("")
        self.scan_rate_label.setVisible(False)
        self.status_bar.addPermanentWidget(self.scan_rate_label)
        
        # ETA label
        self.eta_label = QLabel("")
        self.eta_label.setVisible(False)
        self.status_bar.addPermanentWidget(self.eta_label)

        # Status labels
        self.status_label = QLabel("Ready")
        self.status_bar.addWidget(self.status_label)
        
        # Track scan start time for ETA calculation
        self.scan_start_time = None

    def setup_connections(self):
        """Setup signal connections."""
        # Tree selection changes
        self.results_tree.selectionModel().selectionChanged.connect(self.on_selection_changed)

        # Update snapshots list when tab is activated
        self.tab_widget.currentChanged.connect(self.on_tab_changed)

    def setup_shortcuts(self):
        """Setup keyboard shortcuts."""
        # Ctrl+R for refresh
        refresh_shortcut = QKeySequence.StandardKey.Refresh
        refresh_action = QAction(self)
        refresh_action.setShortcut(refresh_shortcut)
        refresh_action.triggered.connect(self.refresh_results)
        self.addAction(refresh_action)

    def browse_root_directory(self):
        """Browse for root directory to scan."""
        directory = QFileDialog.getExistingDirectory(self, "Select Directory to Scan")
        if directory:
            self.root_path_edit.setText(directory)

    def browse_directory(self, line_edit: QLineEdit):
        """Browse for a directory and set it in the line edit."""
        directory = QFileDialog.getExistingDirectory(self, "Select Directory")
        if directory:
            line_edit.setText(directory)

    def start_scan(self):
        """Start a scan operation."""
        root_path = self.root_path_edit.text().strip()
        if not root_path:
            QMessageBox.warning(self, "Error", "Please select a directory to scan.")
            logging.warning("Scan attempted without selecting a directory")
            return

        if not os.path.exists(root_path):
            QMessageBox.warning(self, "Error", "Selected directory does not exist.")
            logging.error(f"Selected directory does not exist: {root_path}")
            return
        
        logging.info(f"Starting scan of: {root_path}")

        # Get filter rules
        include_text = self.include_text.toPlainText()
        exclude_text = self.exclude_text.toPlainText()
        include_mode = self.pattern_mode_combo.currentText() == "Include"

        if include_mode:
            filter_rules = IncludeExcludeFilter(
                include_patterns=include_text.split('\n') if include_text.strip() else None,
                exclude_patterns=None
            )
        else:
            filter_rules = IncludeExcludeFilter(
                include_patterns=None,
                exclude_patterns=exclude_text.split('\n') if exclude_text.strip() else None
            )

        # Configure scanner
        self.scanner.follow_symlinks = self.follow_symlinks_check.isChecked()
        self.scanner.collect_hashes = self.compute_hashes_check.isChecked()
        self.scanner.deep_scan_metadata = self.deep_scan_check.isChecked()

        # Configure metadata analyzer with entropy calculation
        from core.metadata import MetadataAnalyzer
        compute_entropy = self.compute_entropy_check.isChecked()
        self.scanner.metadata_analyzer = MetadataAnalyzer(compute_entropy=compute_entropy)

        # Disable scan button
        self.scan_button.setEnabled(False)
        self.scan_button.setText("Scanning...")

        # Show progress
        self.progress_bar.setVisible(True)
        self.file_counter_label.setVisible(True)
        self.scan_rate_label.setVisible(True)
        self.eta_label.setVisible(True)
        self.status_label.setText("Scanning...")
        
        # Track scan start time
        self.scan_start_time = time.time()

        # Start scan worker
        self.scan_worker = ScanWorker(self.scanner, root_path, filter_rules)
        self.scan_worker.progress_updated.connect(self.on_scan_progress)
        self.scan_worker.scan_completed.connect(self.on_scan_completed)
        self.scan_worker.scan_error.connect(self.on_scan_error)
        self.scan_worker.start()

    def on_scan_progress(self, progress: ScanProgress):
        """Handle scan progress updates."""
        total_items = progress.files_scanned + progress.directories_scanned
        
        # Update progress bar (indeterminate style since we don't know total)
        if total_items > 0:
            # Use a bouncing style progress
            self.progress_bar.setMaximum(0)  # Indeterminate
        
        # Update file counter
        self.file_counter_label.setText(f"{progress.files_scanned:,} files | {progress.directories_scanned:,} dirs")
        
        # Calculate and display scan rate
        if self.scan_start_time:
            elapsed = time.time() - self.scan_start_time
            if elapsed > 0:
                rate = total_items / elapsed
                self.scan_rate_label.setText(f"{rate:.1f} items/sec")
                
                # Estimate ETA (very rough estimate)
                # Assume we're scanning at a constant rate
                if rate > 0:
                    # This is a simple estimate - real ETA would need more info
                    self.eta_label.setText("Scanning...")
        
        status = f"Scanning: {total_items:,} items found"
        self.status_label.setText(status)

    def on_scan_completed(self, results: Dict[str, ScanEntry]):
        """Handle scan completion."""
        self.current_results = results
        
        logging.info(f"Scan completed: {len(results)} entries found")

        # Update model
        self.results_model.set_scan_results(results)
        
        # Update visualizations
        self.visualization_widget.set_scan_results(results)

        # Save snapshot
        rules_hash = self.cache.get_rules_hash(
            self.include_text.toPlainText(),
            self.exclude_text.toPlainText()
        )
        self.current_snapshot_id = self.cache.save_snapshot(
            self.root_path_edit.text(),
            results,
            rules_hash
        )

        # Update UI
        self.scan_button.setEnabled(True)
        self.scan_button.setText("Start Scan")
        self.progress_bar.setVisible(False)
        self.progress_bar.setMaximum(100)  # Reset to normal mode
        self.file_counter_label.setVisible(False)
        self.scan_rate_label.setVisible(False)
        self.eta_label.setVisible(False)

        total_files = sum(1 for e in results.values() if not e.is_dir)
        total_dirs = sum(1 for e in results.values() if e.is_dir)
        total_size = sum(e.total_size or e.size for e in results.values())
        
        # Calculate scan duration
        scan_duration = time.time() - self.scan_start_time if self.scan_start_time else 0

        self.status_label.setText(f"Scan complete: {total_files:,} files, {total_dirs:,} dirs, {self.results_model._format_size(total_size)} in {scan_duration:.1f}s")

        # Refresh snapshots list
        self.refresh_snapshots_list()

    def on_scan_error(self, error: str):
        """Handle scan errors."""
        self.scan_button.setEnabled(True)
        self.scan_button.setText("Start Scan")
        self.progress_bar.setVisible(False)
        self.progress_bar.setMaximum(100)  # Reset
        self.file_counter_label.setVisible(False)
        self.scan_rate_label.setVisible(False)
        self.eta_label.setVisible(False)
        self.status_label.setText("Ready")

        logging.error(f"Scan failed: {error}")
        QMessageBox.critical(self, "Scan Error", f"Scan failed: {error}")

    def on_selection_changed(self):
        """Handle tree selection changes."""
        selected_indexes = self.results_tree.selectionModel().selectedRows()

        if not selected_indexes:
            self.details_text.clear()
            self.delete_button.setEnabled(False)
            self.permanent_delete_button.setEnabled(False)
            self.scan_defender_button.setEnabled(False)
            self.reveal_button.setEnabled(False)
            return

        # Get selected item
        index = selected_indexes[0]
        item = index.internalPointer()

        if not item or not item.entry:
            return

        # Update details
        entry = item.entry
        details = f"Path: {entry.path}\n"

        if entry.is_dir:
            details += f"Type: Directory\n"
            details += f"Total Size: {self.results_model._format_size(item.total_size)}\n"
            details += f"Items: {item.item_count}\n"
        else:
            details += f"Type: File\n"
            details += f"Size: {self.results_model._format_size(entry.size)}\n"

        from datetime import datetime
        dt = datetime.fromtimestamp(entry.mtime)
        details += f"Modified: {dt.strftime('%Y-%m-%d %H:%M:%S')}\n"

        if entry.flags:
            flags = entry.flags
            if flags.issues:
                details += f"Issues: {'; '.join(flags.issues)}\n"
            if flags.defender_result:
                details += f"Defender: {flags.defender_result}\n"
            if flags.entropy is not None:
                details += f"Entropy: {flags.entropy:.3f}/8.0\n"

        self.details_text.setPlainText(details)

        # Enable action buttons
        self.delete_button.setEnabled(True)
        self.permanent_delete_button.setEnabled(True)
        self.scan_defender_button.setEnabled(not entry.is_dir)
        self.reveal_button.setEnabled(True)

    def delete_selected_items(self):
        """Delete selected items to recycle bin."""
        selected_paths = self._get_selected_paths()
        if not selected_paths:
            return

        if not HAS_SEND2TRASH:
            QMessageBox.warning(self, "Error", "send2trash package not available. Cannot move to recycle bin.")
            logging.error("send2trash package not available")
            return
        
        logging.info(f"Attempting to delete {len(selected_paths)} items to recycle bin")

        reply = QMessageBox.question(
            self, "Confirm Delete",
            f"Are you sure you want to move {len(selected_paths)} item(s) to the recycle bin?",
            QMessageBox.Yes | QMessageBox.No
        )

        if reply != QMessageBox.Yes:
            return

        deleted_count = 0
        errors = []

        for path in selected_paths:
            try:
                send2trash.send2trash(path)
                deleted_count += 1
            except Exception as e:
                errors.append(f"{path}: {str(e)}")

        # Show results
        if deleted_count > 0:
            QMessageBox.information(
                self, "Delete Complete",
                f"Successfully moved {deleted_count} item(s) to recycle bin."
            )

            # Refresh results if current scan results contain deleted items
            if any(path in self.current_results for path in selected_paths):
                # Remove from current results
                for path in selected_paths:
                    if path in self.current_results:
                        del self.current_results[path]

                # Update model
                self.results_model.set_scan_results(self.current_results)

        if errors:
            error_text = "\n".join(errors)
            QMessageBox.warning(
                self, "Delete Errors",
                f"Some items could not be deleted:\n\n{error_text}"
            )

    def permanent_delete_selected_items(self):
        """Permanently delete selected items."""
        selected_paths = self._get_selected_paths()
        if not selected_paths:
            return

        reply = QMessageBox.question(
            self, "Confirm Permanent Delete",
            f"Are you sure you want to permanently delete {len(selected_paths)} item(s)?\n\n"
            "This action cannot be undone!",
            QMessageBox.Yes | QMessageBox.No
        )

        if reply != QMessageBox.Yes:
            return

        # Additional confirmation for large operations
        total_size = sum(
            self.current_results[path].size
            for path in selected_paths
            if path in self.current_results
        )

        if len(selected_paths) > 10 or total_size > 100 * 1024 * 1024:  # 100MB
            reply = QMessageBox.question(
                self, "Final Confirmation",
                f"You are about to permanently delete {len(selected_paths)} item(s) "
                f"totaling {self.results_model._format_size(total_size)}.\n\n"
                "Are you absolutely sure?",
                QMessageBox.Yes | QMessageBox.No
            )

            if reply != QMessageBox.Yes:
                return

        deleted_count = 0
        errors = []

        for path in selected_paths:
            try:
                if os.path.isdir(path):
                    import shutil
                    shutil.rmtree(path)
                else:
                    os.remove(path)
                deleted_count += 1
            except Exception as e:
                errors.append(f"{path}: {str(e)}")

        # Show results
        if deleted_count > 0:
            QMessageBox.information(
                self, "Delete Complete",
                f"Successfully deleted {deleted_count} item(s)."
            )

            # Refresh results if current scan results contain deleted items
            if any(path in self.current_results for path in selected_paths):
                # Remove from current results
                for path in selected_paths:
                    if path in self.current_results:
                        del self.current_results[path]

                # Update model
                self.results_model.set_scan_results(self.current_results)

        if errors:
            error_text = "\n".join(errors)
            QMessageBox.warning(
                self, "Delete Errors",
                f"Some items could not be deleted:\n\n{error_text}"
            )

    def _get_selected_paths(self) -> List[str]:
        """Get paths of currently selected items."""
        selected_indexes = self.results_tree.selectionModel().selectedRows()
        paths = []

        for index in selected_indexes:
            item = index.internalPointer()
            if item and item.entry:
                paths.append(item.entry.path)

        return paths

    def scan_selected_with_defender(self):
        """Scan selected items with Windows Defender."""
        selected_paths = self._get_selected_paths()
        if not selected_paths:
            return

        # Filter to files only (Defender can't scan directories directly)
        file_paths = [p for p in selected_paths if os.path.isfile(p)]
        if not file_paths:
            QMessageBox.information(self, "No Files", "Please select files to scan with Defender.")
            return

        defender = WindowsDefender()
        if not defender.is_available():
            QMessageBox.warning(self, "Defender Unavailable",
                              "Windows Defender is not available on this system.")
            return

        # Disable button during scan
        self.scan_defender_button.setEnabled(False)
        self.scan_defender_button.setText("Scanning...")

        # Show progress
        self.status_label.setText("Scanning with Defender...")

        results = []

        # Scan files synchronously
        for file_path in file_paths:
            result = defender.scan_file(file_path)
            results.append(result)

        # Process results
        clean_count = 0
        infected_count = 0
        error_count = 0
        threats_found = []

        for result in results:
            if result.status == DefenderStatus.CLEAN:
                clean_count += 1
            elif result.status == DefenderStatus.INFECTED:
                infected_count += 1
                threats_found.extend(result.threats_found)
            else:
                error_count += 1

        # Update current results with Defender results
        for result in results:
            if result.path in self.current_results:
                entry = self.current_results[result.path]
                if entry.flags:
                    entry.flags.defender_result = result.details or result.status.value

        # Refresh display
        self.results_model.set_scan_results(self.current_results)

        # Show summary
        summary = f"Defender scan complete:\n\n"
        summary += f"Files scanned: {len(results)}\n"
        summary += f"Clean: {clean_count}\n"
        summary += f"Infected: {infected_count}\n"
        summary += f"Errors: {error_count}\n"

        if threats_found:
            summary += f"\nThreats found: {', '.join(set(threats_found))}"

        QMessageBox.information(self, "Defender Scan Results", summary)

        # Re-enable button
        self.scan_defender_button.setEnabled(True)
        self.scan_defender_button.setText("Scan with Defender")
        self.status_label.setText("Ready")

    def reveal_selected_in_explorer(self):
        """Reveal selected item in file explorer."""
        selected_indexes = self.results_tree.selectionModel().selectedRows()
        if not selected_indexes:
            return

        index = selected_indexes[0]
        item = index.internalPointer()

        if item and item.entry:
            import subprocess
            try:
                if sys.platform == "win32":
                    subprocess.run(["explorer", "/select,", item.entry.path])
                elif sys.platform == "darwin":
                    subprocess.run(["open", "-R", item.entry.path])
                else:
                    subprocess.run(["xdg-open", str(Path(item.entry.path).parent)])
            except subprocess.SubprocessError:
                QMessageBox.warning(self, "Error", "Could not open file explorer.")

    def refresh_results(self):
        """Refresh the current results display."""
        if self.current_results:
            self.results_model.set_scan_results(self.current_results)

    def new_scan(self):
        """Start a new scan."""
        self.results_model.clear()
        self.current_results.clear()
        self.details_text.clear()
        self.root_path_edit.clear()
        self.status_label.setText("Ready")

    def on_tab_changed(self, index: int):
        """Handle tab changes."""
        if self.tab_widget.tabText(index) == "Snapshots":
            self.refresh_snapshots_list()

    def refresh_snapshots_list(self):
        """Refresh the snapshots table."""
        snapshots = self.cache.list_snapshots()

        self.snapshots_table.setRowCount(len(snapshots))

        for row, snapshot in enumerate(snapshots):
            self.snapshots_table.setItem(row, 0, QTableWidgetItem(str(snapshot['id'])))
            self.snapshots_table.setItem(row, 1, QTableWidgetItem(snapshot['root_path']))
            self.snapshots_table.setItem(row, 2, QTableWidgetItem(snapshot['created_at']))
            self.snapshots_table.setItem(row, 3, QTableWidgetItem(str(snapshot['total_files'])))
            self.snapshots_table.setItem(row, 4, QTableWidgetItem(str(snapshot['total_dirs'])))
            self.snapshots_table.setItem(row, 5, QTableWidgetItem(self.results_model._format_size(snapshot['total_size'])))

    def load_selected_snapshot(self):
        """Load the selected snapshot."""
        current_row = self.snapshots_table.currentRow()
        if current_row < 0:
            return

        snapshot_id = int(self.snapshots_table.item(current_row, 0).text())

        snapshot_info, entries = self.cache.load_snapshot(snapshot_id)
        if entries:
            self.current_results = entries
            self.results_model.set_scan_results(entries)
            self.current_snapshot_id = snapshot_id
            self.tab_widget.setCurrentIndex(0)  # Switch to results tab
        else:
            QMessageBox.warning(self, "Error", "Could not load snapshot.")

    def compare_snapshots(self):
        """Compare two selected snapshots."""
        selected_rows = set()
        for item in self.snapshots_table.selectedItems():
            selected_rows.add(item.row())

        if len(selected_rows) != 2:
            QMessageBox.warning(self, "Selection Error",
                              "Please select exactly two snapshots to compare.")
            return

        rows = sorted(list(selected_rows))
        snapshot1_id = int(self.snapshots_table.item(rows[0], 0).text())
        snapshot2_id = int(self.snapshots_table.item(rows[1], 0).text())

        # Load snapshots
        snapshot1_info, snapshot1_data = self.cache.load_snapshot(snapshot1_id)
        snapshot2_info, snapshot2_data = self.cache.load_snapshot(snapshot2_id)

        if not snapshot1_data or not snapshot2_data:
            QMessageBox.warning(self, "Load Error", "Could not load one or both snapshots.")
            return

        # Determine which is older/newer
        from datetime import datetime
        time1 = datetime.fromisoformat(snapshot1_info['created_at'])
        time2 = datetime.fromisoformat(snapshot2_info['created_at'])

        if time1 < time2:
            old_snapshot, new_snapshot = snapshot1_data, snapshot2_data
            old_info, new_info = snapshot1_info, snapshot2_info
        else:
            old_snapshot, new_snapshot = snapshot2_data, snapshot1_data
            old_info, new_info = snapshot2_info, snapshot1_info

        # Perform diff
        diff = SnapshotDiff(old_snapshot, new_snapshot)
        differences = diff.compute()
        summary = diff.get_summary()

        # Create diff display dialog
        dialog = QDialog(self)
        dialog.setWindowTitle("Snapshot Comparison Results")
        dialog.resize(800, 600)

        layout = QVBoxLayout(dialog)

        # Summary
        summary_group = QGroupBox("Summary")
        summary_layout = QVBoxLayout(summary_group)

        summary_text = f"Comparing snapshots:\n"
        summary_text += f"Old: {old_info['root_path']} ({old_info['created_at'][:19]})\n"
        summary_text += f"New: {new_info['root_path']} ({new_info['created_at'][:19]})\n\n"
        summary_text += f"Changes: {summary['added']} added, {summary['removed']} removed, "
        summary_text += f"{summary['modified']} modified, {summary['size_changed']} size changes\n"
        summary_text += f"Net size change: {self.results_model._format_size(summary['total_size_delta'])}"

        summary_label = QLabel(summary_text)
        summary_layout.addWidget(summary_label)

        layout.addWidget(summary_group)

        # Differences table
        diff_table = QTableWidget()
        diff_table.setColumnCount(4)
        diff_table.setHorizontalHeaderLabels(["Type", "Path", "Size Change", "Details"])
        diff_table.horizontalHeader().setStretchLastSection(True)
        diff_table.setAlternatingRowColors(True)

        # Sort by type, then path
        type_order = {'added': 0, 'removed': 1, 'modified': 2, 'size_changed': 3}
        differences.sort(key=lambda d: (type_order.get(d.diff_type.value, 99), d.path))

        diff_table.setRowCount(len(differences))

        for row, diff_item in enumerate(differences):
            # Type
            type_text = diff_item.diff_type.value.upper()
            diff_table.setItem(row, 0, QTableWidgetItem(type_text))

            # Path (relative to root if possible)
            path_item = QTableWidgetItem(diff_item.path)
            diff_table.setItem(row, 1, path_item)

            # Size change
            size_change = ""
            if hasattr(diff_item, 'size_delta') and diff_item.size_delta != 0:
                size_change = f"{self.results_model._format_size(abs(diff_item.size_delta))}"
                if diff_item.size_delta > 0:
                    size_change = "+" + size_change
                else:
                    size_change = "-" + size_change
            diff_table.setItem(row, 2, QTableWidgetItem(size_change))

            # Details
            details = []
            if diff_item.mtime_changed:
                details.append("Modified time changed")
            if diff_item.old_entry and diff_item.new_entry:
                if diff_item.old_entry.is_dir != diff_item.new_entry.is_dir:
                    details.append("Type changed")
            diff_table.setItem(row, 3, QTableWidgetItem("; ".join(details)))

            # Color coding
            if diff_item.diff_type.value == 'added':
                path_item.setBackground(Qt.lightGreen)
            elif diff_item.diff_type.value == 'removed':
                path_item.setBackground(Qt.lightRed)
            elif diff_item.diff_type.value == 'modified':
                path_item.setBackground(Qt.lightYellow)

        diff_table.resizeColumnsToContents()
        layout.addWidget(diff_table)

        # Buttons
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)

        dialog.exec()

    def delete_selected_snapshot(self):
        """Delete the selected snapshot."""
        current_row = self.snapshots_table.currentRow()
        if current_row < 0:
            return

        snapshot_id = int(self.snapshots_table.item(current_row, 0).text())

        reply = QMessageBox.question(
            self, "Confirm Delete",
            "Are you sure you want to delete this snapshot?",
            QMessageBox.Yes | QMessageBox.No
        )

        if reply == QMessageBox.Yes:
            if self.cache.delete_snapshot(snapshot_id):
                self.refresh_snapshots_list()
            else:
                QMessageBox.warning(self, "Error", "Could not delete snapshot.")

    def compare_directories(self):
        """Compare two directories."""
        source_dir = self.source_dir_edit.text().strip()
        dest_dir = self.dest_dir_edit.text().strip()

        if not source_dir or not dest_dir:
            QMessageBox.warning(self, "Missing Paths", "Please specify both source and destination directories.")
            return

        if not os.path.exists(source_dir):
            QMessageBox.warning(self, "Invalid Path", f"Source directory does not exist: {source_dir}")
            return

        if not os.path.exists(dest_dir):
            QMessageBox.warning(self, "Invalid Path", f"Destination directory does not exist: {dest_dir}")
            return

        # Clear previous results
        self.compare_results.clear()
        self.compare_results.append("Comparing directories... Please wait.\n")

        # Perform comparison
        from core.diff import DirectoryDiff
        diff_engine = DirectoryDiff(source_dir, dest_dir)

        try:
            differences = diff_engine.compute_quick_diff()

            # Group differences
            added = [d for d in differences if d.diff_type.value == 'added']
            removed = [d for d in differences if d.diff_type.value == 'removed']
            modified = [d for d in differences if d.diff_type.value == 'modified']

            # Display results
            result_text = f"Directory Comparison Results\n"
            result_text += f"Source: {source_dir}\n"
            result_text += f"Destination: {dest_dir}\n\n"

            result_text += f"Summary:\n"
            result_text += f"Added in source: {len(added)}\n"
            result_text += f"Removed from source: {len(removed)}\n"
            result_text += f"Modified: {len(modified)}\n"
            result_text += f"Total differences: {len(differences)}\n\n"

            if differences:
                result_text += "Details:\n"

                for diff in differences[:100]:  # Limit to first 100 for display
                    if diff.diff_type.value == 'added':
                        result_text += f"[+] {diff.path}\n"
                    elif diff.diff_type.value == 'removed':
                        result_text += f"[-] {diff.path}\n"
                    elif diff.diff_type.value == 'modified':
                        size_change = ""
                        if hasattr(diff, 'size_delta') and diff.size_delta != 0:
                            size_change = f" (size: {self.results_model._format_size(abs(diff.size_delta))}"
                            if diff.size_delta > 0:
                                size_change += " larger)"
                            else:
                                size_change += " smaller)"
                        result_text += f"[M] {diff.path}{size_change}\n"

                if len(differences) > 100:
                    result_text += f"\n... and {len(differences) - 100} more differences\n"

            else:
                result_text += "No differences found.\n"

            self.compare_results.setPlainText(result_text)

        except Exception as e:
            self.compare_results.setPlainText(f"Error during comparison: {str(e)}")

    def setup_backup_tab(self):
        """Setup the backup tab."""
        backup_widget = QWidget()
        backup_layout = QVBoxLayout(backup_widget)

        # Source and destination selection
        paths_layout = QHBoxLayout()

        # Source directory
        source_layout = QVBoxLayout()
        source_layout.addWidget(QLabel("Source Directory:"))
        self.backup_source_edit = QLineEdit()
        source_browse = QPushButton("Browse...")
        source_browse.clicked.connect(lambda: self.browse_directory(self.backup_source_edit))
        source_layout.addWidget(self.backup_source_edit)
        source_layout.addWidget(source_browse)
        paths_layout.addLayout(source_layout)

        # Destination directory
        dest_layout = QVBoxLayout()
        dest_layout.addWidget(QLabel("Destination Directory:"))
        self.backup_dest_edit = QLineEdit()
        dest_browse = QPushButton("Browse...")
        dest_browse.clicked.connect(lambda: self.browse_directory(self.backup_dest_edit))
        dest_layout.addWidget(self.backup_dest_edit)
        dest_layout.addWidget(dest_browse)
        paths_layout.addLayout(dest_layout)

        backup_layout.addLayout(paths_layout)

        # Backup mode selection
        mode_layout = QHBoxLayout()
        mode_layout.addWidget(QLabel("Backup Mode:"))
        self.backup_mode_combo = QComboBox()
        self.backup_mode_combo.addItems(["Mirror Copy", "Zip Archive"])
        mode_layout.addWidget(self.backup_mode_combo)
        mode_layout.addStretch()
        backup_layout.addLayout(mode_layout)

        # Include/exclude patterns
        patterns_group = QGroupBox("Include/Exclude Patterns")
        patterns_layout = QVBoxLayout(patterns_group)

        self.backup_include_text = QPlainTextEdit()
        self.backup_include_text.setMaximumHeight(60)
        self.backup_include_text.setPlaceholderText("*.doc\n*.pdf\nimages/*")
        patterns_layout.addWidget(QLabel("Include patterns (one per line):"))
        patterns_layout.addWidget(self.backup_include_text)

        self.backup_exclude_text = QPlainTextEdit()
        self.backup_exclude_text.setMaximumHeight(60)
        self.backup_exclude_text.setPlaceholderText("*.tmp\ncache/*\n*.log")
        patterns_layout.addWidget(QLabel("Exclude patterns (one per line):"))
        patterns_layout.addWidget(self.backup_exclude_text)

        backup_layout.addWidget(patterns_group)

        # Options
        options_layout = QHBoxLayout()
        self.backup_remove_extraneous_check = QCheckBox("Remove extraneous files (Mirror mode only)")
        self.backup_dry_run_check = QCheckBox("Dry run (preview only)")
        self.backup_dry_run_check.setChecked(True)  # Default to dry run
        options_layout.addWidget(self.backup_remove_extraneous_check)
        options_layout.addWidget(self.backup_dry_run_check)
        options_layout.addStretch()
        backup_layout.addLayout(options_layout)

        # Action buttons
        buttons_layout = QHBoxLayout()
        self.preview_backup_button = QPushButton("Preview Backup")
        self.preview_backup_button.clicked.connect(self.preview_backup)
        buttons_layout.addWidget(self.preview_backup_button)

        self.run_backup_button = QPushButton("Run Backup")
        self.run_backup_button.clicked.connect(self.run_backup)
        self.run_backup_button.setEnabled(False)
        buttons_layout.addWidget(self.run_backup_button)

        buttons_layout.addStretch()
        backup_layout.addLayout(buttons_layout)

        # Results display
        self.backup_results = QTextEdit()
        self.backup_results.setReadOnly(True)
        backup_layout.addWidget(self.backup_results)
        
        # Scheduled backups section
        schedule_group = QGroupBox("Scheduled Backups")
        schedule_layout = QVBoxLayout(schedule_group)
        
        # Schedules table
        self.schedules_table = QTableWidget()
        self.schedules_table.setColumnCount(5)
        self.schedules_table.setHorizontalHeaderLabels(["Name", "Frequency", "Last Run", "Status", "Enabled"])
        self.schedules_table.horizontalHeader().setStretchLastSection(True)
        self.schedules_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.schedules_table.setMaximumHeight(150)
        schedule_layout.addWidget(self.schedules_table)
        
        # Schedule buttons
        schedule_buttons = QHBoxLayout()
        
        add_schedule_btn = QPushButton("Add Schedule")
        add_schedule_btn.clicked.connect(self.add_backup_schedule)
        schedule_buttons.addWidget(add_schedule_btn)
        
        edit_schedule_btn = QPushButton("Edit")
        edit_schedule_btn.clicked.connect(self.edit_backup_schedule)
        schedule_buttons.addWidget(edit_schedule_btn)
        
        delete_schedule_btn = QPushButton("Delete")
        delete_schedule_btn.clicked.connect(self.delete_backup_schedule)
        schedule_buttons.addWidget(delete_schedule_btn)
        
        refresh_schedules_btn = QPushButton("Refresh")
        refresh_schedules_btn.clicked.connect(self.refresh_backup_schedules)
        schedule_buttons.addWidget(refresh_schedules_btn)
        
        schedule_buttons.addStretch()
        schedule_layout.addLayout(schedule_buttons)
        
        backup_layout.addWidget(schedule_group)

        self.tab_widget.addTab(backup_widget, "Backup")
        
        # Load initial schedules
        self.refresh_backup_schedules()

    def setup_windows_cleanup_tab(self):
        """Setup the Windows cleanup tab."""
        cleanup_widget = QWidget()
        cleanup_layout = QVBoxLayout(cleanup_widget)
        
        # Storage overview section
        storage_group = QGroupBox("System Storage Overview")
        storage_layout = QVBoxLayout(storage_group)
        
        # Storage info label
        self.storage_info_label = QLabel("Loading storage information...")
        self.storage_info_label.setWordWrap(True)
        storage_layout.addWidget(self.storage_info_label)
        
        # Refresh storage button
        refresh_storage_btn = QPushButton("Refresh Storage Info")
        refresh_storage_btn.clicked.connect(self.refresh_storage_info)
        storage_layout.addWidget(refresh_storage_btn)
        
        cleanup_layout.addWidget(storage_group)

        # Scope selection
        scope_group = QGroupBox("AppData Scan Scope")
        scope_layout = QVBoxLayout(scope_group)

        self.scope_roaming_check = QCheckBox("Roaming (%APPDATA%)")
        self.scope_roaming_check.setChecked(True)
        self.scope_local_check = QCheckBox("Local (%LOCALAPPDATA%)")
        self.scope_local_check.setChecked(True)
        self.scope_locallow_check = QCheckBox("LocalLow (%USERPROFILE%\\AppData\\LocalLow)")
        self.scope_locallow_check.setChecked(True)

        scope_layout.addWidget(self.scope_roaming_check)
        scope_layout.addWidget(self.scope_local_check)
        scope_layout.addWidget(self.scope_locallow_check)

        cleanup_layout.addWidget(scope_group)

        # Scan button
        scan_layout = QHBoxLayout()
        self.scan_appdata_button = QPushButton("Scan AppData")
        self.scan_appdata_button.clicked.connect(self.scan_appdata)
        scan_layout.addWidget(self.scan_appdata_button)
        scan_layout.addStretch()
        cleanup_layout.addLayout(scan_layout)

        # Results table
        self.cleanup_table = QTableWidget()
        self.cleanup_table.setColumnCount(5)
        self.cleanup_table.setHorizontalHeaderLabels(["Select", "Application", "Size", "Last Modified", "Flags"])
        self.cleanup_table.horizontalHeader().setStretchLastSection(True)
        self.cleanup_table.setAlternatingRowColors(True)
        self.cleanup_table.setSelectionBehavior(QTableWidget.SelectRows)

        # Make first column (checkbox) narrower
        self.cleanup_table.setColumnWidth(0, 60)
        cleanup_layout.addWidget(self.cleanup_table)

        # Action buttons
        actions_layout = QHBoxLayout()

        self.select_all_button = QPushButton("Select All")
        self.select_all_button.clicked.connect(self.select_all_cleanup_items)
        actions_layout.addWidget(self.select_all_button)

        self.clear_selection_button = QPushButton("Clear Selection")
        self.clear_selection_button.clicked.connect(self.clear_cleanup_selection)
        actions_layout.addWidget(self.clear_selection_button)

        actions_layout.addStretch()

        self.delete_cleanup_button = QPushButton("Delete to Recycle Bin")
        self.delete_cleanup_button.clicked.connect(self.delete_selected_cleanup_items)
        self.delete_cleanup_button.setEnabled(False)
        actions_layout.addWidget(self.delete_cleanup_button)

        self.permanent_delete_cleanup_button = QPushButton("Permanently Delete")
        self.permanent_delete_cleanup_button.clicked.connect(self.permanent_delete_cleanup_items)
        self.permanent_delete_cleanup_button.setEnabled(False)
        actions_layout.addWidget(self.permanent_delete_cleanup_button)

        cleanup_layout.addLayout(actions_layout)

        # Results summary
        self.cleanup_summary = QLabel("")
        cleanup_layout.addWidget(self.cleanup_summary)

        self.tab_widget.addTab(cleanup_widget, "Windows Cleanup")
        
        # Load storage info initially
        self.refresh_storage_info()

    def refresh_storage_info(self):
        """Refresh system storage information."""
        try:
            logging.info("Refreshing system storage information...")
            
            # Get drive information
            drives = SystemStorageAnalyzer.get_drive_info()
            
            # Get temp directories
            temp_dirs = SystemStorageAnalyzer.get_temp_directories()
            
            # Get recycle bin size
            recycle_size = SystemStorageAnalyzer.get_recycle_bin_size()
            
            # Get common locations
            common_locations = SystemStorageAnalyzer.get_common_locations()
            
            # Format information
            info_html = "<h3>Drives:</h3><ul>"
            for drive in drives:
                info_html += f"<li><b>{drive['device']}</b> ({drive['mountpoint']}) - "
                info_html += f"{self.results_model._format_size(drive['used'])} used of "
                info_html += f"{self.results_model._format_size(drive['total'])} "
                info_html += f"({drive['percent']:.1f}% full)</li>"
            info_html += "</ul>"
            
            if temp_dirs:
                info_html += "<h3>Temporary Directories:</h3><ul>"
                for temp in temp_dirs:
                    info_html += f"<li><b>{temp['path']}</b>: "
                    info_html += f"{self.results_model._format_size(temp['size'])} "
                    info_html += f"({temp['file_count']:,} files)</li>"
                info_html += "</ul>"
                
            if recycle_size is not None:
                info_html += f"<h3>Recycle Bin:</h3>"
                info_html += f"<p>{self.results_model._format_size(recycle_size)}</p>"
                
            if common_locations:
                info_html += "<h3>User Folders:</h3><ul>"
                for loc in sorted(common_locations, key=lambda x: x['size'], reverse=True):
                    info_html += f"<li><b>{loc['name']}</b>: "
                    info_html += f"{self.results_model._format_size(loc['size'])}</li>"
                info_html += "</ul>"
                
            self.storage_info_label.setText(info_html)
            logging.info("Storage information refreshed successfully")
            
        except Exception as e:
            self.storage_info_label.setText(f"Error loading storage information: {str(e)}")
            logging.error(f"Error refreshing storage info: {str(e)}")
    
    def toggle_log_panel(self):
        """Toggle the visibility of the log panel."""
        if self.log_dock.isVisible():
            self.log_dock.hide()
            self.toggle_log_action.setText("Show Activity &Log")
            self.toggle_log_action.setChecked(False)
        else:
            self.log_dock.show()
            self.toggle_log_action.setText("Hide Activity &Log")
            self.toggle_log_action.setChecked(True)
            
    def export_results_csv(self):
        """Export current scan results to CSV."""
        if not self.current_results:
            QMessageBox.warning(self, "No Data", "No scan results to export. Please run a scan first.")
            return
            
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export to CSV",
            f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            "CSV Files (*.csv);;All Files (*.*)"
        )
        
        if file_path:
            logging.info(f"Exporting results to CSV: {file_path}")
            if DataExporter.export_scan_results_csv(self.current_results, file_path):
                QMessageBox.information(self, "Success", f"Results exported to {file_path}")
                logging.info("Export successful")
            else:
                QMessageBox.warning(self, "Error", "Failed to export results")
                logging.error("Export failed")
                
    def export_results_json(self):
        """Export current scan results to JSON."""
        if not self.current_results:
            QMessageBox.warning(self, "No Data", "No scan results to export. Please run a scan first.")
            return
            
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export to JSON",
            f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            "JSON Files (*.json);;All Files (*.*)"
        )
        
        if file_path:
            logging.info(f"Exporting results to JSON: {file_path}")
            if DataExporter.export_scan_results_json(self.current_results, file_path):
                QMessageBox.information(self, "Success", f"Results exported to {file_path}")
                logging.info("Export successful")
            else:
                QMessageBox.warning(self, "Error", "Failed to export results")
                logging.error("Export failed")
    
    def cleanup_snapshots(self):
        """Clean up old snapshots."""
        logging.info("Cleaning up old snapshots...")
        self.cache.cleanup_old_snapshots()
        self.refresh_snapshots_list()
        logging.info("Old snapshots cleaned up")
        QMessageBox.information(self, "Cleanup", "Old snapshots cleaned up.")

    def preview_backup(self):
        """Preview backup operations."""
        source_dir = self.backup_source_edit.text().strip()
        dest_dir = self.backup_dest_edit.text().strip()

        if not source_dir or not dest_dir:
            QMessageBox.warning(self, "Missing Paths", "Please specify both source and destination directories.")
            return

        if not os.path.exists(source_dir):
            QMessageBox.warning(self, "Invalid Source", f"Source directory does not exist: {source_dir}")
            return

        if not os.path.exists(dest_dir):
            QMessageBox.warning(self, "Invalid Destination", f"Destination directory does not exist: {dest_dir}")
            return

        # Get filter rules
        include_text = self.backup_include_text.toPlainText()
        exclude_text = self.backup_exclude_text.toPlainText()
        filter_rules = IncludeExcludeFilter(
            include_patterns=include_text.split('\n') if include_text.strip() else None,
            exclude_patterns=exclude_text.split('\n') if exclude_text.strip() else None
        )

        # Get backup mode
        mode_text = self.backup_mode_combo.currentText()
        mode = BackupMode.ZIP if mode_text == "Zip Archive" else BackupMode.MIRROR

        # Show progress
        self.status_label.setText("Creating backup preview...")
        self.backup_results.clear()
        self.backup_results.append("Creating backup preview...\n")

        try:
            # Create preview
            preview = self.backup_engine.create_preview(
                source_dir,
                dest_dir,
                mode,
                filter_rules,
                self.backup_remove_extraneous_check.isChecked(),
                lambda msg: self.status_label.setText(f"Preview: {msg}")
            )

            self.current_backup_preview = preview

            # Display results
            summary = preview.get_summary()
            result_text = f"Backup Preview - {mode.value.upper()} Mode\n"
            result_text += f"Source: {source_dir}\n"
            result_text += f"Destination: {dest_dir}\n\n"

            result_text += f"Summary:\n"
            result_text += f"Files to copy: {summary['copy_count']}\n"
            result_text += f"Files to update: {summary['update_count']}\n"
            result_text += f"Files to skip: {summary['skip_count']}\n"
            if mode == BackupMode.MIRROR and self.backup_remove_extraneous_check.isChecked():
                result_text += f"Files to delete: {summary['delete_count']}\n"
            result_text += f"Total copy size: {self.results_model._format_size(summary['total_copy_size'])}\n"
            result_text += f"Net size change: {self.results_model._format_size(summary['net_size_delta'])}\n\n"

            if preview.items:
                result_text += "Actions:\n"
                for item in preview.items[:50]:  # Limit display
                    action_icon = {
                        "copy": "[+] ",
                        "update": "[U] ",
                        "skip": "[=] ",
                        "delete": "[-] "
                    }.get(item.action.value, "[?] ")
                    result_text += f"{action_icon}{item.relative_path}\n"

                if len(preview.items) > 50:
                    result_text += f"\n... and {len(preview.items) - 50} more items\n"

            self.backup_results.setPlainText(result_text)
            self.run_backup_button.setEnabled(True)

        except Exception as e:
            self.backup_results.setPlainText(f"Error creating preview: {str(e)}")

        self.status_label.setText("Ready")

    def run_backup(self):
        """Execute the backup."""
        if not self.current_backup_preview:
            QMessageBox.warning(self, "No Preview", "Please create a preview first.")
            return

        dry_run = self.backup_dry_run_check.isChecked()

        if not dry_run:
            reply = QMessageBox.question(
                self, "Confirm Backup",
                f"Are you sure you want to run this backup?\n\n"
                f"This will copy/update {self.current_backup_preview.get_summary()['copy_count']} files.",
                QMessageBox.Yes | QMessageBox.No
            )

            if reply != QMessageBox.Yes:
                return

        # Disable buttons during backup
        self.preview_backup_button.setEnabled(False)
        self.run_backup_button.setEnabled(False)
        self.run_backup_button.setText("Running...")

        self.status_label.setText("Running backup...")

        try:
            results = self.backup_engine.execute_backup(
                self.current_backup_preview,
                dry_run,
                lambda item, progress: (
                    self.status_label.setText(f"Backup: {item}"),
                    self.progress_bar.setValue(int(progress * 100))
                )
            )

            # Show results
            result_text = self.backup_results.toPlainText() + "\n\n--- BACKUP RESULTS ---\n"

            if dry_run:
                result_text += "DRY RUN - No files were actually modified\n\n"

            result_text += f"Successful: {len(results['successful'])}\n"
            result_text += f"Errors: {len(results['errors'])}\n"

            if results['successful']:
                result_text += "\nSuccessful operations:\n"
                for success in results['successful'][:20]:  # Limit display
                    result_text += f"✓ {success}\n"

            if results['errors']:
                result_text += "\nErrors:\n"
                for error in results['errors'][:10]:  # Limit display
                    result_text += f"✗ {error}\n"

            self.backup_results.setPlainText(result_text)

        except Exception as e:
            self.backup_results.append(f"\nError during backup: {str(e)}")

        # Re-enable buttons
        self.preview_backup_button.setEnabled(True)
        self.run_backup_button.setEnabled(True)
        self.run_backup_button.setText("Run Backup")
        self.status_label.setText("Ready")
        self.progress_bar.setValue(0)

    def scan_appdata(self):
        """Scan AppData directories for cleanup."""
        scopes = set()
        if self.scope_roaming_check.isChecked():
            scopes.add(AppDataScope.ROAMING)
        if self.scope_local_check.isChecked():
            scopes.add(AppDataScope.LOCAL)
        if self.scope_locallow_check.isChecked():
            scopes.add(AppDataScope.LOCAL_LOW)

        if not scopes:
            QMessageBox.warning(self, "No Scope Selected", "Please select at least one AppData scope to scan.")
            return

        # Clear previous results
        self.cleanup_table.setRowCount(0)
        self.cleanup_summary.setText("")
        self.delete_cleanup_button.setEnabled(False)
        self.permanent_delete_cleanup_button.setEnabled(False)

        # Show progress
        self.status_label.setText("Scanning AppData...")

        try:
            cleanup_items = self.cleanup_engine.scan_appdata(
                scopes,
                lambda msg: self.status_label.setText(f"Scanning: {msg}")
            )

            # Populate table
            self.cleanup_table.setRowCount(len(cleanup_items))

            for row, item in enumerate(cleanup_items):
                # Checkbox for selection
                checkbox = QCheckBox()
                # Pre-select safe items
                if item.is_safe_to_delete:
                    checkbox.setChecked(True)
                self.cleanup_table.setCellWidget(row, 0, checkbox)

                # Application name
                self.cleanup_table.setItem(row, 1, QTableWidgetItem(item.app_name))

                # Size
                size_text = self.results_model._format_size(item.size)
                self.cleanup_table.setItem(row, 2, QTableWidgetItem(size_text))

                # Last modified
                modified_text = item.last_modified.strftime("%Y-%m-%d %H:%M")
                self.cleanup_table.setItem(row, 3, QTableWidgetItem(modified_text))

                # Flags
                flags = []
                if item.is_safe_to_delete:
                    flags.append("Safe")
                if item.needs_caution:
                    flags.append("Caution")
                if "large_size" in [f.value for f in item.flags]:
                    flags.append("Large")
                if "orphaned" in [f.value for f in item.flags]:
                    flags.append("Orphaned")
                if "stale_data" in [f.value for f in item.flags]:
                    flags.append("Stale")

                flags_text = ", ".join(flags) if flags else "Unknown"
                self.cleanup_table.setItem(row, 4, QTableWidgetItem(flags_text))

                # Store item reference in checkbox
                checkbox.setProperty("cleanup_item", item)

            # Update summary
            summary = self.cleanup_engine.get_appdata_summary(cleanup_items)
            summary_text = f"Found {summary['total_items']} applications, "
            summary_text += f"total size: {self.results_model._format_size(summary['total_size'])}, "
            summary_text += f"safe to delete: {summary['safe_items_count']} "
            summary_text += f"({self.results_model._format_size(summary['safe_size_total'])})"
            self.cleanup_summary.setText(summary_text)

            # Enable action buttons if items found
            if cleanup_items:
                self.delete_cleanup_button.setEnabled(True)
                self.permanent_delete_cleanup_button.setEnabled(True)

        except Exception as e:
            QMessageBox.critical(self, "Scan Error", f"Error scanning AppData: {str(e)}")

        self.status_label.setText("Ready")

    def select_all_cleanup_items(self):
        """Select all cleanup items."""
        for row in range(self.cleanup_table.rowCount()):
            checkbox = self.cleanup_table.cellWidget(row, 0)
            if checkbox:
                checkbox.setChecked(True)

    def clear_cleanup_selection(self):
        """Clear all cleanup selections."""
        for row in range(self.cleanup_table.rowCount()):
            checkbox = self.cleanup_table.cellWidget(row, 0)
            if checkbox:
                checkbox.setChecked(False)

    def delete_selected_cleanup_items(self):
        """Delete selected cleanup items to recycle bin."""
        selected_items = self._get_selected_cleanup_items()
        if not selected_items:
            return

        if not HAS_SEND2TRASH:
            QMessageBox.warning(self, "Error", "send2trash package not available. Cannot move to recycle bin.")
            return

        total_size = sum(item.size for item in selected_items)
        reply = QMessageBox.question(
            self, "Confirm Delete",
            f"Are you sure you want to move {len(selected_items)} AppData folders to the recycle bin?\n\n"
            f"Total size: {self.results_model._format_size(total_size)}\n\n"
            "Some applications may not work correctly after their data is removed.",
            QMessageBox.Yes | QMessageBox.No
        )

        if reply != QMessageBox.Yes:
            return

        self._execute_cleanup_deletion(selected_items, use_recycle_bin=True)

    def permanent_delete_cleanup_items(self):
        """Permanently delete selected cleanup items."""
        selected_items = self._get_selected_cleanup_items()
        if not selected_items:
            return

        total_size = sum(item.size for item in selected_items)
        reply = QMessageBox.question(
            self, "Confirm Permanent Delete",
            f"Are you sure you want to permanently delete {len(selected_items)} AppData folders?\n\n"
            f"Total size: {self.results_model._format_size(total_size)}\n\n"
            "This action cannot be undone and may break applications!",
            QMessageBox.Yes | QMessageBox.No
        )

        if reply != QMessageBox.Yes:
            return

        self._execute_cleanup_deletion(selected_items, use_recycle_bin=False)

    def _get_selected_cleanup_items(self) -> List[CleanupItem]:
        """Get selected cleanup items."""
        selected_items = []
        for row in range(self.cleanup_table.rowCount()):
            checkbox = self.cleanup_table.cellWidget(row, 0)
            if checkbox and checkbox.isChecked():
                item = checkbox.property("cleanup_item")
                if item:
                    selected_items.append(item)
        return selected_items

    def _execute_cleanup_deletion(self, items: List[CleanupItem], use_recycle_bin: bool):
        """Execute cleanup deletion."""
        # Disable buttons during deletion
        self.delete_cleanup_button.setEnabled(False)
        self.permanent_delete_cleanup_button.setEnabled(False)
        self.select_all_button.setEnabled(False)
        self.clear_selection_button.setEnabled(False)

        self.status_label.setText("Deleting AppData...")

        try:
            results = self.cleanup_engine.delete_items(
                items,
                use_recycle_bin,
                dry_run=False,
                progress_callback=lambda item, progress: (
                    self.status_label.setText(f"Deleting: {item}"),
                    self.progress_bar.setValue(int(progress * 100))
                )
            )

            # Show results
            successful_count = len(results['successful'])
            error_count = len(results['errors'])

            if successful_count > 0:
                QMessageBox.information(
                    self, "Cleanup Complete",
                    f"Successfully {'moved to recycle bin' if use_recycle_bin else 'deleted'} "
                    f"{successful_count} AppData folders."
                )

                # Refresh the table to remove deleted items
                self.scan_appdata()

            if error_count > 0:
                error_text = "\n".join(results['errors'][:5])  # Show first 5 errors
                if error_count > 5:
                    error_text += f"\n... and {error_count - 5} more errors"
                QMessageBox.warning(
                    self, "Cleanup Errors",
                    f"Some items could not be deleted:\n\n{error_text}"
                )

        except Exception as e:
            QMessageBox.critical(self, "Delete Error", f"Error during deletion: {str(e)}")

        # Re-enable buttons
        self.delete_cleanup_button.setEnabled(True)
        self.permanent_delete_cleanup_button.setEnabled(True)
        self.select_all_button.setEnabled(True)
        self.clear_selection_button.setEnabled(True)
        self.status_label.setText("Ready")
        self.progress_bar.setValue(0)

    def save_preferences(self):
        """Save user preferences to QSettings."""
        # Backup preferences
        self.settings.setValue("backup/source_path", self.backup_source_edit.text())
        self.settings.setValue("backup/dest_path", self.backup_dest_edit.text())
        self.settings.setValue("backup/mode", self.backup_mode_combo.currentText())
        self.settings.setValue("backup/include_patterns", self.backup_include_text.toPlainText())
        self.settings.setValue("backup/exclude_patterns", self.backup_exclude_text.toPlainText())
        self.settings.setValue("backup/remove_extraneous", self.backup_remove_extraneous_check.isChecked())
        self.settings.setValue("backup/dry_run", self.backup_dry_run_check.isChecked())

        # Cleanup preferences
        self.settings.setValue("cleanup/scope_roaming", self.scope_roaming_check.isChecked())
        self.settings.setValue("cleanup/scope_local", self.scope_local_check.isChecked())
        self.settings.setValue("cleanup/scope_locallow", self.scope_locallow_check.isChecked())

        # Scan preferences
        self.settings.setValue("scan/root_path", self.root_path_edit.text())
        self.settings.setValue("scan/include_patterns", self.include_text.toPlainText())
        self.settings.setValue("scan/exclude_patterns", self.exclude_text.toPlainText())
        self.settings.setValue("scan/pattern_mode", self.pattern_mode_combo.currentText())
        self.settings.setValue("scan/follow_symlinks", self.follow_symlinks_check.isChecked())
        self.settings.setValue("scan/compute_hashes", self.compute_hashes_check.isChecked())
        self.settings.setValue("scan/compute_entropy", self.compute_entropy_check.isChecked())
        self.settings.setValue("scan/deep_scan", self.deep_scan_check.isChecked())

        # Compare preferences
        self.settings.setValue("compare/source_dir", self.source_dir_edit.text())
        self.settings.setValue("compare/dest_dir", self.dest_dir_edit.text())

    def restore_preferences(self):
        """Restore user preferences from QSettings."""
        # Backup preferences
        self.backup_source_edit.setText(self.settings.value("backup/source_path", ""))
        self.backup_dest_edit.setText(self.settings.value("backup/dest_path", ""))
        backup_mode = self.settings.value("backup/mode", "Mirror Copy")
        index = self.backup_mode_combo.findText(backup_mode)
        if index >= 0:
            self.backup_mode_combo.setCurrentIndex(index)
        self.backup_include_text.setPlainText(self.settings.value("backup/include_patterns", ""))
        self.backup_exclude_text.setPlainText(self.settings.value("backup/exclude_patterns", ""))
        self.backup_remove_extraneous_check.setChecked(bool(self.settings.value("backup/remove_extraneous", False)))
        self.backup_dry_run_check.setChecked(bool(self.settings.value("backup/dry_run", True)))

        # Cleanup preferences
        self.scope_roaming_check.setChecked(bool(self.settings.value("cleanup/scope_roaming", True)))
        self.scope_local_check.setChecked(bool(self.settings.value("cleanup/scope_local", True)))
        self.scope_locallow_check.setChecked(bool(self.settings.value("cleanup/scope_locallow", True)))

        # Scan preferences
        self.root_path_edit.setText(self.settings.value("scan/root_path", ""))
        self.include_text.setPlainText(self.settings.value("scan/include_patterns", ""))
        self.exclude_text.setPlainText(self.settings.value("scan/exclude_patterns", ""))
        pattern_mode = self.settings.value("scan/pattern_mode", "Exclude")
        index = self.pattern_mode_combo.findText(pattern_mode)
        if index >= 0:
            self.pattern_mode_combo.setCurrentIndex(index)
        self.follow_symlinks_check.setChecked(bool(self.settings.value("scan/follow_symlinks", False)))
        self.compute_hashes_check.setChecked(bool(self.settings.value("scan/compute_hashes", False)))
        self.compute_entropy_check.setChecked(bool(self.settings.value("scan/compute_entropy", False)))
        self.deep_scan_check.setChecked(bool(self.settings.value("scan/deep_scan", False)))

        # Compare preferences
        self.source_dir_edit.setText(self.settings.value("compare/source_dir", ""))
        self.dest_dir_edit.setText(self.settings.value("compare/dest_dir", ""))

    def save_window_state(self):
        """Save window geometry and state to QSettings."""
        self.settings.setValue("window/geometry", self.saveGeometry())
        self.settings.setValue("window/state", self.saveState())
        self.settings.setValue("window/splitter", self.findChild(QSplitter).saveState() if self.findChild(QSplitter) else None)

    def restore_window_state(self):
        """Restore window geometry and state from QSettings."""
        geometry = self.settings.value("window/geometry")
        if geometry:
            self.restoreGeometry(geometry)

        state = self.settings.value("window/state")
        if state:
            self.restoreState(state)

        splitter_state = self.settings.value("window/splitter")
        if splitter_state and self.findChild(QSplitter):
            self.findChild(QSplitter).restoreState(splitter_state)

    def refresh_backup_schedules(self):
        """Refresh the backup schedules table."""
        schedules = self.backup_scheduler.list_schedules()
        
        self.schedules_table.setRowCount(len(schedules))
        
        for row, schedule in enumerate(schedules):
            self.schedules_table.setItem(row, 0, QTableWidgetItem(schedule['name']))
            self.schedules_table.setItem(row, 1, QTableWidgetItem(schedule['frequency']))
            self.schedules_table.setItem(row, 2, QTableWidgetItem(schedule['last_run'] or "Never"))
            self.schedules_table.setItem(row, 3, QTableWidgetItem(schedule['last_status'] or "Pending"))
            self.schedules_table.setItem(row, 4, QTableWidgetItem("Yes" if schedule['enabled'] else "No"))
            
    def add_backup_schedule(self):
        """Add a new backup schedule."""
        # Create simple dialog for schedule
        from PySide6.QtWidgets import QDialog, QFormLayout, QSpinBox, QTimeEdit, QHBoxLayout
        from PySide6.QtCore import QTime
        
        dialog = QDialog(self)
        dialog.setWindowTitle("Add Backup Schedule")
        dialog.resize(400, 350)
        
        layout = QFormLayout(dialog)
        
        name_edit = QLineEdit()
        layout.addRow("Schedule Name:", name_edit)
        
        source_edit = QLineEdit(self.backup_source_edit.text())
        source_btn = QPushButton("Browse")
        source_btn.clicked.connect(lambda: self.browse_directory(source_edit))
        source_layout = QHBoxLayout()
        source_layout.addWidget(source_edit)
        source_layout.addWidget(source_btn)
        layout.addRow("Source:", source_layout)
        
        dest_edit = QLineEdit(self.backup_dest_edit.text())
        dest_btn = QPushButton("Browse")
        dest_btn.clicked.connect(lambda: self.browse_directory(dest_edit))
        dest_layout = QHBoxLayout()
        dest_layout.addWidget(dest_edit)
        dest_layout.addWidget(dest_btn)
        layout.addRow("Destination:", dest_layout)
        
        mode_combo = QComboBox()
        mode_combo.addItems(["Mirror Copy", "Zip Archive"])
        layout.addRow("Mode:", mode_combo)
        
        freq_combo = QComboBox()
        freq_combo.addItems(["Daily", "Weekly", "Monthly"])
        layout.addRow("Frequency:", freq_combo)
        
        time_edit = QTimeEdit()
        time_edit.setTime(QTime(2, 0))  # Default 2 AM
        layout.addRow("Time:", time_edit)
        
        day_spin = QSpinBox()
        day_spin.setRange(0, 31)
        day_spin.setValue(1)
        layout.addRow("Day (Weekly=0-6, Monthly=1-31):", day_spin)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)
        
        if dialog.exec() == QDialog.Accepted:
            try:
                name = name_edit.text()
                source = source_edit.text()
                dest = dest_edit.text()
                
                if not name or not source or not dest:
                    QMessageBox.warning(self, "Error", "Please fill all required fields")
                    return
                    
                mode = BackupMode.ZIP if mode_combo.currentText() == "Zip Archive" else BackupMode.MIRROR
                freq_map = {
                    "Daily": ScheduleFrequency.DAILY,
                    "Weekly": ScheduleFrequency.WEEKLY,
                    "Monthly": ScheduleFrequency.MONTHLY
                }
                frequency = freq_map[freq_combo.currentText()]
                time_str = time_edit.time().toString("HH:mm")
                day_value = day_spin.value()
                
                schedule_id = self.backup_scheduler.create_schedule(
                    name=name,
                    source_path=source,
                    dest_path=dest,
                    mode=mode,
                    frequency=frequency,
                    time_of_day=time_str,
                    day_of_week=day_value if frequency == ScheduleFrequency.WEEKLY else None,
                    day_of_month=day_value if frequency == ScheduleFrequency.MONTHLY else None
                )
                
                self.refresh_backup_schedules()
                QMessageBox.information(self, "Success", f"Schedule created with ID: {schedule_id}")
                logging.info(f"Created backup schedule: {name}")
                
            except Exception as e:
                QMessageBox.warning(self, "Error", f"Failed to create schedule: {str(e)}")
                logging.error(f"Failed to create schedule: {str(e)}")
                
    def edit_backup_schedule(self):
        """Edit selected backup schedule."""
        current_row = self.schedules_table.currentRow()
        if current_row < 0:
            QMessageBox.warning(self, "No Selection", "Please select a schedule to edit")
            return
            
        QMessageBox.information(self, "Not Implemented", "Schedule editing will be available in a future update")
        
    def delete_backup_schedule(self):
        """Delete selected backup schedule."""
        current_row = self.schedules_table.currentRow()
        if current_row < 0:
            QMessageBox.warning(self, "No Selection", "Please select a schedule to delete")
            return
            
        name = self.schedules_table.item(current_row, 0).text()
        
        reply = QMessageBox.question(
            self, "Confirm Delete",
            f"Are you sure you want to delete the schedule '{name}'?",
            QMessageBox.Yes | QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            try:
                # Get schedule ID from schedules list
                schedules = self.backup_scheduler.list_schedules()
                schedule_id = schedules[current_row]['id']
                
                self.backup_scheduler.delete_schedule(schedule_id)
                self.refresh_backup_schedules()
                
                QMessageBox.information(self, "Success", "Schedule deleted")
                logging.info(f"Deleted backup schedule: {name}")
                
            except Exception as e:
                QMessageBox.warning(self, "Error", f"Failed to delete schedule: {str(e)}")
                logging.error(f"Failed to delete schedule: {str(e)}")
    
    def closeEvent(self, event):
        """Handle window close event."""
        # Shutdown scheduler
        self.backup_scheduler.shutdown()
        
        # Save preferences and window state
        self.save_preferences()
        self.save_window_state()
        event.accept()
