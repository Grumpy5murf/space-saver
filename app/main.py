#!/usr/bin/env python3
"""
Space Saver - Desktop app for scanning drives and managing large files
"""

import sys
import os
from pathlib import Path

# Add parent directory to Python path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt, QDir
from PySide6.QtGui import QFont, QIcon

from ui.main_window import MainWindow


def setup_application():
    """Setup the Qt application with proper settings and theme."""
    app = QApplication(sys.argv)
    app.setApplicationName("Space Saver")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("Space Saver Team")

    # High DPI scaling is enabled by default in Qt6, these attributes are deprecated

    # Set default font (try to use SF-like font on macOS/Windows)
    font = QFont()
    if sys.platform == "darwin":
        font.setFamily("SF Pro Text")
    elif sys.platform == "win32":
        font.setFamily("Segoe UI")
    else:
        font.setFamily("Ubuntu")
    font.setPointSize(13)
    app.setFont(font)

    return app


def load_stylesheet():
    """Load the macOS-like stylesheet."""
    style_path = Path(__file__).parent / "ui" / "styles" / "mac.qss"
    if style_path.exists():
        with open(style_path, 'r', encoding='utf-8') as f:
            return f.read()
    return ""


def main():
    """Main application entry point."""
    app = setup_application()

    # Load and apply stylesheet
    stylesheet = load_stylesheet()
    if stylesheet:
        app.setStyleSheet(stylesheet)

    # Create and show main window
    window = MainWindow()
    window.show()

    # Start event loop
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
