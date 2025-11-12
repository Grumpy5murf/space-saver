"""
Storage visualization widgets using PyQtGraph.
"""

import os
from typing import Dict, List, Tuple, Optional
from collections import defaultdict
from pathlib import Path

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
    QComboBox, QFileDialog, QMessageBox, QTabWidget
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor

import numpy as np
import pyqtgraph as pg
from pyqtgraph import QtGui

from core.scanner import ScanEntry


class StorageVisualizationWidget(QWidget):
    """Widget for displaying storage visualizations."""
    
    item_clicked = Signal(str)  # Emits path when item is clicked
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.scan_results = {}
        self.setup_ui()
        
    def setup_ui(self):
        """Setup the UI components."""
        layout = QVBoxLayout(self)
        
        # Top toolbar
        toolbar = QHBoxLayout()
        
        toolbar.addWidget(QLabel("Visualization Type:"))
        self.viz_type_combo = QComboBox()
        self.viz_type_combo.addItems(["Pie Chart", "Bar Chart", "Tree Map"])
        self.viz_type_combo.currentTextChanged.connect(self.update_visualization)
        toolbar.addWidget(self.viz_type_combo)
        
        toolbar.addWidget(QLabel("Group By:"))
        self.group_combo = QComboBox()
        self.group_combo.addItems(["File Type", "Top Directories", "Size Range"])
        self.group_combo.currentTextChanged.connect(self.update_visualization)
        toolbar.addWidget(self.group_combo)
        
        toolbar.addStretch()
        
        # Export button
        export_btn = QPushButton("Export Image")
        export_btn.clicked.connect(self.export_image)
        toolbar.addWidget(export_btn)
        
        layout.addLayout(toolbar)
        
        # Tabs for different visualizations
        self.viz_tabs = QTabWidget()
        
        # Pie chart tab
        self.pie_widget = pg.PlotWidget()
        self.pie_widget.setBackground('w')
        self.pie_widget.hideAxis('left')
        self.pie_widget.hideAxis('bottom')
        self.viz_tabs.addTab(self.pie_widget, "Pie Chart")
        
        # Bar chart tab
        self.bar_widget = pg.PlotWidget()
        self.bar_widget.setBackground('w')
        self.bar_widget.setLabel('left', 'Size', units='B')
        self.bar_widget.setLabel('bottom', 'Category')
        self.viz_tabs.addTab(self.bar_widget, "Bar Chart")
        
        # Summary tab
        self.summary_widget = QWidget()
        self.summary_layout = QVBoxLayout(self.summary_widget)
        self.summary_label = QLabel("No data to display")
        self.summary_label.setWordWrap(True)
        self.summary_layout.addWidget(self.summary_label)
        self.summary_layout.addStretch()
        self.viz_tabs.addTab(self.summary_widget, "Summary")
        
        layout.addWidget(self.viz_tabs)
        
    def set_scan_results(self, results: Dict[str, ScanEntry]):
        """Set scan results and update visualizations."""
        self.scan_results = results
        self.update_visualization()
        
    def update_visualization(self):
        """Update the visualization based on current settings."""
        if not self.scan_results:
            return
            
        group_by = self.group_combo.currentText()
        
        if group_by == "File Type":
            data = self._group_by_file_type()
        elif group_by == "Top Directories":
            data = self._group_by_top_directories()
        else:  # Size Range
            data = self._group_by_size_range()
            
        self._update_pie_chart(data)
        self._update_bar_chart(data)
        self._update_summary(data)
        
    def _group_by_file_type(self) -> List[Tuple[str, int]]:
        """Group files by extension."""
        type_sizes = defaultdict(int)
        
        for entry in self.scan_results.values():
            if not entry.is_dir:
                ext = Path(entry.path).suffix.lower()
                if not ext:
                    ext = "No extension"
                type_sizes[ext] += entry.size
                
        # Sort by size and take top 10
        sorted_types = sorted(type_sizes.items(), key=lambda x: x[1], reverse=True)
        
        # Combine smaller items into "Other"
        if len(sorted_types) > 10:
            top_10 = sorted_types[:10]
            other_size = sum(size for _, size in sorted_types[10:])
            if other_size > 0:
                top_10.append(("Other", other_size))
            return top_10
        
        return sorted_types
        
    def _group_by_top_directories(self) -> List[Tuple[str, int]]:
        """Get top 10 directories by size."""
        dir_sizes = {}
        
        for entry in self.scan_results.values():
            if entry.is_dir:
                dir_name = Path(entry.path).name or entry.path
                total_size = entry.total_size if hasattr(entry, 'total_size') else entry.size
                dir_sizes[dir_name] = total_size
                
        # Sort and take top 10
        sorted_dirs = sorted(dir_sizes.items(), key=lambda x: x[1], reverse=True)[:10]
        return sorted_dirs
        
    def _group_by_size_range(self) -> List[Tuple[str, int]]:
        """Group files by size ranges."""
        ranges = {
            "< 1 KB": (0, 1024),
            "1 KB - 10 KB": (1024, 10*1024),
            "10 KB - 100 KB": (10*1024, 100*1024),
            "100 KB - 1 MB": (100*1024, 1024*1024),
            "1 MB - 10 MB": (1024*1024, 10*1024*1024),
            "10 MB - 100 MB": (10*1024*1024, 100*1024*1024),
            "100 MB - 1 GB": (100*1024*1024, 1024*1024*1024),
            "> 1 GB": (1024*1024*1024, float('inf'))
        }
        
        range_counts = defaultdict(int)
        
        for entry in self.scan_results.values():
            if not entry.is_dir:
                for range_name, (min_size, max_size) in ranges.items():
                    if min_size <= entry.size < max_size:
                        range_counts[range_name] += entry.size
                        break
                        
        # Return in order
        result = []
        for range_name in ranges.keys():
            if range_counts[range_name] > 0:
                result.append((range_name, range_counts[range_name]))
                
        return result
        
    def _update_pie_chart(self, data: List[Tuple[str, int]]):
        """Update pie chart visualization."""
        self.pie_widget.clear()
        
        if not data:
            return
            
        total = sum(size for _, size in data)
        if total == 0:
            return
            
        # Generate colors
        colors = self._generate_colors(len(data))
        
        # Calculate angles
        angles = []
        current_angle = 0
        for name, size in data:
            angle = (size / total) * 360
            angles.append((name, current_angle, angle, size))
            current_angle += angle
            
        # Draw pie slices (simplified - PyQtGraph doesn't have native pie charts)
        # We'll draw as filled polygons
        center_x, center_y = 0, 0
        radius = 1.0
        
        for i, (name, start_angle, sweep_angle, size) in enumerate(angles):
            # Create slice
            num_points = max(int(sweep_angle / 5), 3)
            angles_list = [start_angle + (sweep_angle * j / num_points) for j in range(num_points + 1)]
            
            x_coords = [center_x] + [center_x + radius * np.cos(np.radians(a)) for a in angles_list]
            y_coords = [center_y] + [center_y + radius * np.sin(np.radians(a)) for a in angles_list]
            
            # Create polygon
            brush = pg.mkBrush(colors[i])
            pen = pg.mkPen(color='w', width=2)
            self.pie_widget.plot(x_coords, y_coords, fillLevel=0, brush=brush, pen=pen)
            
        # Add legend with percentages
        legend_text = []
        for name, size in data:
            percentage = (size / total) * 100
            size_str = self._format_size(size)
            legend_text.append(f"{name}: {size_str} ({percentage:.1f}%)")
            
        # Display legend in title
        self.pie_widget.setTitle("\n".join(legend_text[:5]))  # Show top 5 in title
        
    def _update_bar_chart(self, data: List[Tuple[str, int]]):
        """Update bar chart visualization."""
        self.bar_widget.clear()
        
        if not data:
            return
            
        # Prepare data
        x_pos = list(range(len(data)))
        y_values = [size for _, size in data]
        labels = [name[:15] + "..." if len(name) > 15 else name for name, _ in data]
        
        # Generate colors
        colors = self._generate_colors(len(data))
        
        # Create bar chart
        bar_width = 0.6
        bars = pg.BarGraphItem(
            x=x_pos, 
            height=y_values, 
            width=bar_width,
            brushes=colors,
            pen=pg.mkPen(color='w', width=2)
        )
        self.bar_widget.addItem(bars)
        
        # Set X axis labels
        x_ticks = [(i, label) for i, label in enumerate(labels)]
        x_axis = self.bar_widget.getAxis('bottom')
        x_axis.setTicks([x_ticks])
        
        # Format Y axis to show human-readable sizes
        y_axis = self.bar_widget.getAxis('left')
        y_axis.setLabel('Size')
        
    def _update_summary(self, data: List[Tuple[str, int]]):
        """Update summary text."""
        if not self.scan_results:
            self.summary_label.setText("No data to display")
            return
            
        total_files = sum(1 for e in self.scan_results.values() if not e.is_dir)
        total_dirs = sum(1 for e in self.scan_results.values() if e.is_dir)
        total_size = sum(e.size for e in self.scan_results.values() if not e.is_dir)
        
        summary = f"<h3>Scan Summary</h3>"
        summary += f"<p><b>Total Files:</b> {total_files:,}</p>"
        summary += f"<p><b>Total Directories:</b> {total_dirs:,}</p>"
        summary += f"<p><b>Total Size:</b> {self._format_size(total_size)}</p>"
        summary += f"<br><h4>Top Items:</h4><ul>"
        
        for name, size in data[:10]:
            summary += f"<li><b>{name}:</b> {self._format_size(size)}</li>"
            
        summary += "</ul>"
        
        self.summary_label.setText(summary)
        
    def _generate_colors(self, count: int) -> List:
        """Generate a list of distinct colors."""
        colors = []
        for i in range(count):
            hue = (i * 360 / count) % 360
            color = QColor.fromHsv(int(hue), 200, 230)
            colors.append(color.rgb())
        return colors
        
    def _format_size(self, size: int) -> str:
        """Format size in human readable format."""
        if size == 0:
            return "0 B"
            
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0
            
        return f"{size:.1f} PB"
        
    def export_image(self):
        """Export current visualization as image."""
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Visualization",
            "storage_visualization.png",
            "PNG Image (*.png);;JPEG Image (*.jpg);;All Files (*.*)"
        )
        
        if file_path:
            try:
                # Get current tab widget
                current_widget = self.viz_tabs.currentWidget()
                
                if isinstance(current_widget, pg.PlotWidget):
                    exporter = pg.exporters.ImageExporter(current_widget.plotItem)
                    exporter.export(file_path)
                    QMessageBox.information(self, "Success", f"Visualization exported to {file_path}")
                else:
                    QMessageBox.warning(self, "Error", "Cannot export summary tab")
            except Exception as e:
                QMessageBox.warning(self, "Error", f"Failed to export: {str(e)}")

