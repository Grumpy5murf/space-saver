"""
Export functionality for scan results, comparisons, and other data.
"""

import csv
import json
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path

from core.scanner import ScanEntry
from core.diff import DiffItem


class DataExporter:
    """Handles exporting data to various formats."""
    
    @staticmethod
    def export_scan_results_csv(results: Dict[str, ScanEntry], output_path: str) -> bool:
        """
        Export scan results to CSV format.
        
        Args:
            results: Dictionary of path -> ScanEntry
            output_path: Path to output CSV file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
                # Define columns
                fieldnames = [
                    'path', 'name', 'type', 'size', 'size_formatted',
                    'modified', 'is_hidden', 'is_system', 'is_readonly',
                    'is_executable', 'has_macros', 'risk_level', 'issues'
                ]
                
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                
                for path, entry in results.items():
                    row = {
                        'path': entry.path,
                        'name': Path(entry.path).name,
                        'type': 'Directory' if entry.is_dir else Path(entry.path).suffix or 'File',
                        'size': entry.size,
                        'size_formatted': DataExporter._format_size(entry.size),
                        'modified': datetime.fromtimestamp(entry.mtime).isoformat(),
                        'is_hidden': entry.flags.is_hidden if entry.flags else False,
                        'is_system': entry.flags.is_system if entry.flags else False,
                        'is_readonly': entry.flags.is_readonly if entry.flags else False,
                        'is_executable': entry.flags.is_executable if entry.flags else False,
                        'has_macros': entry.flags.has_macros if entry.flags else False,
                        'risk_level': entry.flags.risk_level.value if entry.flags and entry.flags.risk_level else '',
                        'issues': '; '.join(entry.flags.issues) if entry.flags and entry.flags.issues else ''
                    }
                    writer.writerow(row)
                    
            return True
        except Exception as e:
            print(f"Error exporting to CSV: {e}")
            return False
            
    @staticmethod
    def export_scan_results_json(results: Dict[str, ScanEntry], output_path: str) -> bool:
        """
        Export scan results to JSON format.
        
        Args:
            results: Dictionary of path -> ScanEntry
            output_path: Path to output JSON file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            # Convert to serializable format
            data = {
                'export_date': datetime.now().isoformat(),
                'total_entries': len(results),
                'entries': []
            }
            
            for path, entry in results.items():
                entry_data = {
                    'path': entry.path,
                    'name': Path(entry.path).name,
                    'is_dir': entry.is_dir,
                    'size': entry.size,
                    'size_formatted': DataExporter._format_size(entry.size),
                    'modified': datetime.fromtimestamp(entry.mtime).isoformat(),
                    'modified_timestamp': entry.mtime
                }
                
                if hasattr(entry, 'total_size') and entry.total_size:
                    entry_data['total_size'] = entry.total_size
                    entry_data['total_size_formatted'] = DataExporter._format_size(entry.total_size)
                    
                if hasattr(entry, 'children_count') and entry.children_count:
                    entry_data['children_count'] = entry.children_count
                
                if entry.flags:
                    entry_data['flags'] = {
                        'risk_level': entry.flags.risk_level.value if entry.flags.risk_level else None,
                        'is_hidden': entry.flags.is_hidden,
                        'is_system': entry.flags.is_system,
                        'is_readonly': entry.flags.is_readonly,
                        'is_executable': entry.flags.is_executable,
                        'has_macros': entry.flags.has_macros,
                        'has_alternate_streams': entry.flags.has_alternate_streams,
                        'issues': entry.flags.issues,
                        'defender_result': entry.flags.defender_result
                    }
                    
                data['entries'].append(entry_data)
                
            with open(output_path, 'w', encoding='utf-8') as jsonfile:
                json.dump(data, jsonfile, indent=2, ensure_ascii=False)
                
            return True
        except Exception as e:
            print(f"Error exporting to JSON: {e}")
            return False
            
    @staticmethod
    def export_comparison_csv(differences: List[DiffItem], output_path: str) -> bool:
        """
        Export comparison results to CSV format.
        
        Args:
            differences: List of DiffItem objects
            output_path: Path to output CSV file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
                fieldnames = [
                    'change_type', 'path', 'old_size', 'new_size', 'size_delta',
                    'size_delta_formatted', 'mtime_changed', 'is_dir'
                ]
                
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                
                for diff in differences:
                    row = {
                        'change_type': diff.diff_type.value,
                        'path': diff.path,
                        'old_size': diff.old_entry.size if diff.old_entry else 0,
                        'new_size': diff.new_entry.size if diff.new_entry else 0,
                        'size_delta': diff.size_delta if hasattr(diff, 'size_delta') else 0,
                        'size_delta_formatted': DataExporter._format_size_delta(
                            diff.size_delta if hasattr(diff, 'size_delta') else 0
                        ),
                        'mtime_changed': diff.mtime_changed if hasattr(diff, 'mtime_changed') else False,
                        'is_dir': diff.is_dir
                    }
                    writer.writerow(row)
                    
            return True
        except Exception as e:
            print(f"Error exporting comparison to CSV: {e}")
            return False
            
    @staticmethod
    def export_comparison_json(differences: List[DiffItem], output_path: str) -> bool:
        """
        Export comparison results to JSON format.
        
        Args:
            differences: List of DiffItem objects
            output_path: Path to output JSON file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            data = {
                'export_date': datetime.now().isoformat(),
                'total_differences': len(differences),
                'differences': []
            }
            
            for diff in differences:
                diff_data = {
                    'change_type': diff.diff_type.value,
                    'path': diff.path,
                    'is_dir': diff.is_dir
                }
                
                if diff.old_entry:
                    diff_data['old_entry'] = {
                        'size': diff.old_entry.size,
                        'size_formatted': DataExporter._format_size(diff.old_entry.size),
                        'modified': datetime.fromtimestamp(diff.old_entry.mtime).isoformat()
                    }
                    
                if diff.new_entry:
                    diff_data['new_entry'] = {
                        'size': diff.new_entry.size,
                        'size_formatted': DataExporter._format_size(diff.new_entry.size),
                        'modified': datetime.fromtimestamp(diff.new_entry.mtime).isoformat()
                    }
                    
                if hasattr(diff, 'size_delta'):
                    diff_data['size_delta'] = diff.size_delta
                    diff_data['size_delta_formatted'] = DataExporter._format_size_delta(diff.size_delta)
                    
                if hasattr(diff, 'mtime_changed'):
                    diff_data['mtime_changed'] = diff.mtime_changed
                    
                data['differences'].append(diff_data)
                
            with open(output_path, 'w', encoding='utf-8') as jsonfile:
                json.dump(data, jsonfile, indent=2, ensure_ascii=False)
                
            return True
        except Exception as e:
            print(f"Error exporting comparison to JSON: {e}")
            return False
            
    @staticmethod
    def _format_size(size: int) -> str:
        """Format size in human readable format."""
        if size == 0:
            return "0 B"
            
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0
            
        return f"{size:.1f} PB"
        
    @staticmethod
    def _format_size_delta(delta: int) -> str:
        """Format size delta with +/- sign."""
        if delta == 0:
            return "0 B"
            
        sign = "+" if delta > 0 else "-"
        abs_delta = abs(delta)
        
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if abs_delta < 1024.0:
                return f"{sign}{abs_delta:.1f} {unit}"
            abs_delta /= 1024.0
            
        return f"{sign}{abs_delta:.1f} PB"

