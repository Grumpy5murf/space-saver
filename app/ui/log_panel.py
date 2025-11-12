"""
Collapsible logging panel for Space Saver application.
"""

import sys
import logging
from datetime import datetime
from typing import Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QPlainTextEdit,
    QComboBox, QLabel, QFileDialog, QMessageBox
)
from PySide6.QtCore import Qt, Signal, QObject
from PySide6.QtGui import QTextCursor, QColor, QTextCharFormat, QFont


class LogHandler(logging.Handler, QObject):
    """Custom logging handler that emits signals for Qt."""
    
    log_emitted = Signal(str, int)  # message, level
    
    def __init__(self):
        logging.Handler.__init__(self)
        QObject.__init__(self)
        
    def emit(self, record):
        """Emit log record as Qt signal."""
        try:
            msg = self.format(record)
            self.log_emitted.emit(msg, record.levelno)
        except Exception:
            self.handleError(record)


class LogPanel(QWidget):
    """Collapsible logging panel with color-coded output."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setup_ui()
        self.setup_logging()
        
    def setup_ui(self):
        """Setup the UI components."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        
        # Top toolbar
        toolbar = QHBoxLayout()
        
        # Log level filter
        toolbar.addWidget(QLabel("Level:"))
        self.level_combo = QComboBox()
        self.level_combo.addItems(["All", "DEBUG", "INFO", "WARNING", "ERROR"])
        self.level_combo.setCurrentText("INFO")
        self.level_combo.currentTextChanged.connect(self.on_level_changed)
        toolbar.addWidget(self.level_combo)
        
        toolbar.addStretch()
        
        # Clear button
        self.clear_button = QPushButton("Clear")
        self.clear_button.clicked.connect(self.clear_logs)
        toolbar.addWidget(self.clear_button)
        
        # Save button
        self.save_button = QPushButton("Save to File")
        self.save_button.clicked.connect(self.save_logs)
        toolbar.addWidget(self.save_button)
        
        layout.addLayout(toolbar)
        
        # Log text area
        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumBlockCount(1000)  # Limit to last 1000 lines
        
        # Set monospace font
        font = QFont("Consolas" if sys.platform == "win32" else "Monaco")
        font.setPointSize(9)
        self.log_text.setFont(font)
        
        layout.addWidget(self.log_text)
        
        # Status label
        self.status_label = QLabel("Ready")
        self.status_label.setStyleSheet("color: #888; font-size: 9px;")
        layout.addWidget(self.status_label)
        
        # Track current log level filter
        self.current_level = logging.INFO
        
    def setup_logging(self):
        """Setup logging handler."""
        self.log_handler = LogHandler()
        self.log_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s',
            datefmt='%H:%M:%S'
        ))
        self.log_handler.log_emitted.connect(self.append_log)
        
        # Add to root logger
        root_logger = logging.getLogger()
        root_logger.addHandler(self.log_handler)
        root_logger.setLevel(logging.DEBUG)  # Capture all levels
        
    def append_log(self, message: str, level: int):
        """Append a log message with appropriate formatting."""
        # Filter by level
        if level < self.current_level:
            return
            
        # Color code by level
        color = self._get_color_for_level(level)
        
        # Create formatted text
        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.End)
        
        # Set color format
        format = QTextCharFormat()
        format.setForeground(QColor(color))
        
        cursor.insertText(message + "\n", format)
        
        # Auto-scroll to bottom
        self.log_text.setTextCursor(cursor)
        self.log_text.ensureCursorVisible()
        
        # Update status
        self.status_label.setText(f"Last log: {datetime.now().strftime('%H:%M:%S')}")
        
    def _get_color_for_level(self, level: int) -> str:
        """Get color hex code for log level."""
        if level >= logging.ERROR:
            return "#dc3545"  # Red
        elif level >= logging.WARNING:
            return "#fd7e14"  # Orange
        elif level >= logging.INFO:
            return "#28a745"  # Green
        else:  # DEBUG
            return "#6c757d"  # Gray
            
    def on_level_changed(self, level_text: str):
        """Handle log level filter change."""
        level_map = {
            "All": logging.DEBUG,
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR
        }
        self.current_level = level_map.get(level_text, logging.INFO)
        
    def clear_logs(self):
        """Clear all log messages."""
        self.log_text.clear()
        self.status_label.setText("Logs cleared")
        
    def save_logs(self):
        """Save logs to a file."""
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Logs",
            f"space_saver_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            "Text Files (*.txt);;All Files (*.*)"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(self.log_text.toPlainText())
                QMessageBox.information(self, "Success", f"Logs saved to {file_path}")
            except Exception as e:
                QMessageBox.warning(self, "Error", f"Failed to save logs: {str(e)}")
                
    def log_info(self, message: str):
        """Convenience method to log info message."""
        logging.info(message)
        
    def log_warning(self, message: str):
        """Convenience method to log warning message."""
        logging.warning(message)
        
    def log_error(self, message: str):
        """Convenience method to log error message."""
        logging.error(message)
        
    def log_debug(self, message: str):
        """Convenience method to log debug message."""
        logging.debug(message)


