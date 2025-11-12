"""
Qt models for displaying scan results in tree views.
"""

import os
from typing import Dict, List, Optional
from pathlib import Path

from PySide6.QtCore import Qt, QAbstractItemModel, QModelIndex, QPersistentModelIndex
from PySide6.QtGui import QIcon

from core.scanner import ScanEntry
from core.metadata import RiskLevel


class TreeItem:
    """Item in the scan results tree."""

    def __init__(self, entry: Optional[ScanEntry] = None, parent: Optional['TreeItem'] = None):
        self.entry = entry
        self.parent = parent
        self.children: List['TreeItem'] = []
        self._child_map: Dict[str, 'TreeItem'] = {}

        if entry and entry.is_dir:
            self._total_size = entry.total_size or 0
            self._item_count = entry.children_count or 0
        else:
            self._total_size = entry.size if entry else 0
            self._item_count = 1 if entry else 0

    def append_child(self, child: 'TreeItem'):
        """Add a child item."""
        child.parent = self
        self.children.append(child)
        if child.entry:
            self._child_map[child.entry.path] = child
        self._update_totals()

    def child(self, row: int) -> Optional['TreeItem']:
        """Get child at row."""
        if 0 <= row < len(self.children):
            return self.children[row]
        return None

    def child_count(self) -> int:
        """Get number of children."""
        return len(self.children)

    def row(self) -> int:
        """Get row index in parent."""
        if self.parent:
            return self.parent.children.index(self)
        return 0

    def _update_totals(self):
        """Update total size and item count from children."""
        if not self.entry or not self.entry.is_dir:
            return

        self._total_size = self.entry.size  # Directory itself
        self._item_count = 0

        for child in self.children:
            self._total_size += child._total_size
            self._item_count += child._item_count

    @property
    def total_size(self) -> int:
        """Get total size (including children for directories)."""
        return self._total_size

    @property
    def item_count(self) -> int:
        """Get total item count (including children for directories)."""
        return self._item_count

    @property
    def display_name(self) -> str:
        """Get display name for the item."""
        if not self.entry:
            return "Root"
        return Path(self.entry.path).name or self.entry.path

    @property
    def full_path(self) -> str:
        """Get full path."""
        return self.entry.path if self.entry else ""

    @property
    def risk_color(self) -> Optional[str]:
        """Get color based on risk level."""
        if not self.entry or not self.entry.flags:
            return None

        risk = self.entry.flags.risk_level
        if risk == RiskLevel.HIGH:
            return "#dc3545"  # Red
        elif risk == RiskLevel.MEDIUM:
            return "#fd7e14"  # Orange
        elif risk == RiskLevel.LOW:
            return "#ffc107"  # Yellow

        return None


class ScanTreeModel(QAbstractItemModel):
    """Qt model for displaying scan results in a tree view."""

    # Column definitions
    COLUMNS = [
        ("Name", "display_name"),
        ("Type", "file_type"),
        ("Size", "formatted_size"),
        ("Items", "item_count"),
        ("Flags", "flags_display"),
        ("Modified", "formatted_mtime")
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.root_item = TreeItem()
        self._sort_column = 0
        self._sort_order = Qt.AscendingOrder

    def set_scan_results(self, entries: Dict[str, ScanEntry]):
        """Set scan results to display."""
        self.beginResetModel()

        # Clear existing data
        self.root_item = TreeItem()

        # Build tree structure
        path_to_item = {}

        # Sort paths by depth for proper parent-child relationships
        sorted_paths = sorted(entries.keys(), key=lambda p: len(Path(p).parts))

        for path in sorted_paths:
            entry = entries[path]
            item = TreeItem(entry)

            # Find parent
            parent_path = str(Path(path).parent)
            if parent_path in path_to_item:
                parent_item = path_to_item[parent_path]
                parent_item.append_child(item)
            else:
                # Top-level item
                self.root_item.append_child(item)

            path_to_item[path] = item

        self.endResetModel()

    def clear(self):
        """Clear all data."""
        self.beginResetModel()
        self.root_item = TreeItem()
        self.endResetModel()

    def columnCount(self, parent=QModelIndex()) -> int:
        """Get number of columns."""
        return len(self.COLUMNS)

    def rowCount(self, parent=QModelIndex()) -> int:
        """Get number of rows for parent."""
        if not parent.isValid():
            return self.root_item.child_count()

        parent_item = parent.internalPointer()
        return parent_item.child_count()

    def headerData(self, section: int, orientation: Qt.Orientation, role=Qt.DisplayRole):
        """Get header data."""
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section][0]
        return None

    def data(self, index: QModelIndex, role=Qt.DisplayRole):
        """Get data for index."""
        if not index.isValid():
            return None

        item = index.internalPointer()

        if role == Qt.DisplayRole:
            return self._get_display_data(item, index.column())
        elif role == Qt.DecorationRole and index.column() == 0:
            return self._get_icon(item)
        elif role == Qt.ForegroundRole:
            color = item.risk_color
            if color:
                from PySide6.QtGui import QColor
                return QColor(color)
        elif role == Qt.ToolTipRole:
            return self._get_tooltip(item)

        return None

    def _get_display_data(self, item: TreeItem, column: int) -> str:
        """Get display data for column."""
        if not item.entry:
            return ""

        if column >= len(self.COLUMNS):
            return ""

        attr_name = self.COLUMNS[column][1]

        if attr_name == "display_name":
            return item.display_name
        elif attr_name == "file_type":
            if item.entry.is_dir:
                return "Folder"
            else:
                ext = Path(item.entry.path).suffix.lower()
                return ext[1:].upper() if ext else "File"
        elif attr_name == "formatted_size":
            return self._format_size(item.total_size if item.entry.is_dir else item.entry.size)
        elif attr_name == "item_count":
            return str(item.item_count) if item.entry.is_dir else ""
        elif attr_name == "flags_display":
            return self._get_flags_display(item)
        elif attr_name == "formatted_mtime":
            from datetime import datetime
            dt = datetime.fromtimestamp(item.entry.mtime)
            return dt.strftime("%Y-%m-%d %H:%M")

        return ""

    def _get_icon(self, item: TreeItem) -> Optional[QIcon]:
        """Get appropriate icon for item."""
        if not item.entry:
            return None

        # Use system icons
        from PySide6.QtWidgets import QFileIconProvider
        provider = QFileIconProvider()

        if item.entry.is_dir:
            return provider.icon(QFileIconProvider.Folder)
        else:
            # For files, try to get icon by extension
            return provider.icon(QFileIconProvider.File)

    def _get_flags_display(self, item: TreeItem) -> str:
        """Get flags display string."""
        if not item.entry or not item.entry.flags:
            return ""

        flags = item.entry.flags
        indicators = []

        if flags.risk_level:
            indicators.append(flags.risk_level.value.upper())

        if flags.is_system:
            indicators.append("SYS")
        if flags.is_hidden:
            indicators.append("HID")
        if flags.is_readonly:
            indicators.append("RO")
        if flags.has_alternate_streams:
            indicators.append("ADS")
        if flags.is_executable:
            indicators.append("EXE")
        if flags.has_macros:
            indicators.append("MAC")

        if flags.defender_result:
            indicators.append("DEF")

        return " | ".join(indicators) if indicators else ""

    def _get_tooltip(self, item: TreeItem) -> str:
        """Get tooltip with detailed information."""
        if not item.entry:
            return ""

        lines = [f"Path: {item.entry.path}"]

        if item.entry.is_dir:
            lines.append(f"Total size: {self._format_size(item.total_size)}")
            lines.append(f"Items: {item.item_count}")
        else:
            lines.append(f"Size: {self._format_size(item.entry.size)}")

        if item.entry.flags:
            flags = item.entry.flags
            if flags.issues:
                lines.append("Issues: " + "; ".join(flags.issues))
            if flags.defender_result:
                lines.append(f"Defender: {flags.defender_result}")

        return "\n".join(lines)

    def _format_size(self, size: int) -> str:
        """Format size in human readable format."""
        if size == 0:
            return "0 B"

        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0

        return f"{size:.1f} PB"

    def index(self, row: int, column: int, parent=QModelIndex()) -> QModelIndex:
        """Get index for row/column/parent."""
        if not self.hasIndex(row, column, parent):
            return QModelIndex()

        parent_item = self.root_item if not parent.isValid() else parent.internalPointer()

        child_item = parent_item.child(row)
        if child_item:
            return self.createIndex(row, column, child_item)

        return QModelIndex()

    def parent(self, index: QModelIndex) -> QModelIndex:
        """Get parent index."""
        if not index.isValid():
            return QModelIndex()

        child_item = index.internalPointer()
        parent_item = child_item.parent

        if parent_item == self.root_item:
            return QModelIndex()

        return self.createIndex(parent_item.row(), 0, parent_item)

    def sort(self, column: int, order: Qt.SortOrder = Qt.AscendingOrder):
        """Sort the model by column."""
        self._sort_column = column
        self._sort_order = order

        # For now, implement simple sorting
        # In a full implementation, you'd sort the tree recursively
        self.beginResetModel()
        # Sort children of root
        self._sort_children(self.root_item, column, order)
        self.endResetModel()

    def _sort_children(self, parent_item: TreeItem, column: int, order: Qt.SortOrder):
        """Sort children of an item."""
        if column == 0:  # Name
            reverse = order == Qt.DescendingOrder
            parent_item.children.sort(key=lambda x: x.display_name.lower(), reverse=reverse)
        elif column == 2:  # Size
            reverse = order == Qt.DescendingOrder
            parent_item.children.sort(key=lambda x: x.total_size, reverse=reverse)
        elif column == 5:  # Modified
            reverse = order == Qt.DescendingOrder
            parent_item.children.sort(key=lambda x: x.entry.mtime if x.entry else 0, reverse=reverse)

        # Update row indices
        for i, child in enumerate(parent_item.children):
            child.row()  # This will be updated when accessed

        # Recursively sort children
        for child in parent_item.children:
            if child.entry and child.entry.is_dir:
                self._sort_children(child, column, order)
