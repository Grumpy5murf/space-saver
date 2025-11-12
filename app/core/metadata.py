"""
File metadata analysis and heuristic-based flagging for suspicious content.
"""

import os
import stat
import math
from enum import Enum
from typing import Dict, List, Optional, Tuple
from pathlib import Path


class RiskLevel(Enum):
    """Risk levels for flagged files."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FileFlags:
    """Container for file flags and metadata."""

    def __init__(self):
        self.risk_level: Optional[RiskLevel] = None
        self.issues: List[str] = []
        self.is_system: bool = False
        self.is_hidden: bool = False
        self.is_readonly: bool = False
        self.has_alternate_streams: bool = False
        self.is_executable: bool = False
        self.has_macros: bool = False
        self.defender_result: Optional[str] = None
        self.entropy: Optional[float] = None  # Shannon entropy

    def to_dict(self) -> Dict:
        """Convert to dictionary for storage."""
        return {
            'risk_level': self.risk_level.value if self.risk_level else None,
            'issues': self.issues,
            'is_system': self.is_system,
            'is_hidden': self.is_hidden,
            'is_readonly': self.is_readonly,
            'has_alternate_streams': self.has_alternate_streams,
            'is_executable': self.is_executable,
            'has_macros': self.has_macros,
            'defender_result': self.defender_result,
            'entropy': self.entropy
        }

    @classmethod
    def from_dict(cls, data: Dict) -> 'FileFlags':
        """Create from dictionary."""
        flags = cls()
        if data.get('risk_level'):
            flags.risk_level = RiskLevel(data['risk_level'])
        flags.issues = data.get('issues', [])
        flags.is_system = data.get('is_system', False)
        flags.is_hidden = data.get('is_hidden', False)
        flags.is_readonly = data.get('is_readonly', False)
        flags.has_alternate_streams = data.get('has_alternate_streams', False)
        flags.is_executable = data.get('is_executable', False)
        flags.has_macros = data.get('has_macros', False)
        flags.defender_result = data.get('defender_result')
        flags.entropy = data.get('entropy')
        return flags


class MetadataAnalyzer:
    """Analyzes file metadata and applies heuristic rules."""

    # Suspicious file extensions
    SUSPICIOUS_EXTENSIONS = {
        '.exe', '.dll', '.bat', '.cmd', '.scr', '.pif', '.com', '.vbs', '.js', '.jar',
        '.msi', '.ps1', '.hta', '.wsf', '.wsh', '.reg', '.scf', '.lnk', '.inf',
        '.docm', '.xlsm', '.pptm', '.xlam'  # Office macros
    }

    # Double extension patterns (common malware tactic)
    DOUBLE_EXT_PATTERNS = [
        '.txt.exe', '.jpg.exe', '.png.exe', '.gif.exe', '.pdf.exe',
        '.doc.exe', '.xls.exe', '.ppt.exe', '.mp3.exe', '.mp4.exe',
        '.zip.exe', '.rar.exe', '.txt.vbs', '.jpg.vbs', '.pdf.js'
    ]

    # User directories where executables are suspicious
    USER_DIRS = {'Desktop', 'Documents', 'Downloads', 'Pictures', 'Videos', 'Music'}

    def __init__(self, compute_entropy: bool = False):
        """
        Initialize metadata analyzer.
        
        Args:
            compute_entropy: Whether to compute entropy for executables (expensive)
        """
        self.platform = os.name
        self.compute_entropy = compute_entropy

    def analyze_file(self, path: str, stat_info: os.stat_result, deep_scan: bool = False) -> FileFlags:
        """
        Analyze a file and return flags.

        Args:
            path: File path
            stat_info: os.stat result
            deep_scan: Whether to perform expensive operations (ADS, entropy, etc.)

        Returns:
            FileFlags with analysis results
        """
        flags = FileFlags()
        path_obj = Path(path)

        # Basic attributes (fast)
        flags.is_system = bool(stat_info.st_file_attributes & stat.FILE_ATTRIBUTE_SYSTEM) if hasattr(stat_info, 'st_file_attributes') else False
        flags.is_hidden = bool(stat_info.st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN) if hasattr(stat_info, 'st_file_attributes') else path_obj.name.startswith('.')
        flags.is_readonly = not (stat_info.st_mode & stat.S_IWUSR)

        # Check for executables (fast - just extension check)
        flags.is_executable = self._is_executable_fast(path)

        # Expensive operations only in deep scan mode
        if deep_scan:
            # Check for alternate data streams (Windows only, very slow)
            if self.platform == 'nt':
                flags.has_alternate_streams = self._has_alternate_streams(path)

            # Check for macros (Office files) - could be expensive for large files
            flags.has_macros = self._has_macros(path)

            # Calculate entropy for executables if enabled
            if self.compute_entropy and flags.is_executable and not os.path.isdir(path):
                flags.entropy = self._calculate_entropy(path)

        # Apply basic heuristics (always done, but lightweight)
        risk_level, issues = self._apply_heuristics(path, flags)
        flags.risk_level = risk_level
        flags.issues = issues

        return flags

    def _is_executable_fast(self, path: str) -> bool:
        """Fast check if file is executable (extension-based only)."""
        path_obj = Path(path)
        return path_obj.suffix.lower() in self.SUSPICIOUS_EXTENSIONS

    def _is_executable(self, path: str) -> bool:
        """Check if file is executable."""
        path_obj = Path(path)

        # Check extension
        if path_obj.suffix.lower() in self.SUSPICIOUS_EXTENSIONS:
            return True

        # Check file permissions (Unix-like)
        if self.platform != 'nt':
            try:
                stat_info = os.stat(path)
                return bool(stat_info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            except OSError:
                pass

        return False

    def _has_alternate_streams(self, path: str) -> bool:
        """Check for alternate data streams on Windows."""
        if self.platform != 'nt':
            return False

        try:
            import subprocess
            # Use streams.exe or PowerShell to check for ADS
            result = subprocess.run(
                ['powershell', '-Command', f'Get-Item "{path}" | Get-Item -Stream * | Measure-Object | %{{ $_.Count }}'],
                capture_output=True, text=True, timeout=5
            )
            return result.returncode == 0 and int(result.stdout.strip()) > 1
        except (subprocess.TimeoutExpired, ValueError, subprocess.SubprocessError):
            return False

    def _has_macros(self, path: str) -> bool:
        """Check if Office file contains macros."""
        path_obj = Path(path)
        ext = path_obj.suffix.lower()

        # Office files that can contain macros
        macro_exts = {'.docm', '.xlsm', '.pptm', '.xlam', '.doc', '.xls', '.ppt'}

        if ext not in macro_exts:
            return False

        # For now, just flag based on extension
        # In a real implementation, you'd need to parse the file
        return ext in {'.docm', '.xlsm', '.pptm', '.xlam'}

    def _apply_heuristics(self, path: str, flags: FileFlags) -> Tuple[Optional[RiskLevel], List[str]]:
        """
        Apply heuristic rules to determine risk level.

        Returns:
            Tuple of (risk_level, issues_list)
        """
        issues = []
        max_risk = RiskLevel.LOW

        path_obj = Path(path)
        filename = path_obj.name.lower()

        # Double extensions
        for pattern in self.DOUBLE_EXT_PATTERNS:
            if filename.endswith(pattern):
                issues.append(f"Double extension pattern: {pattern}")
                max_risk = max(max_risk, RiskLevel.MEDIUM)

        # Executable in user directory
        if flags.is_executable:
            parent_parts = [p.lower() for p in path_obj.parts[:-1]]
            if any(part in self.USER_DIRS for part in parent_parts):
                issues.append("Executable in user directory")
                max_risk = max(max_risk, RiskLevel.MEDIUM)

        # Hidden executable
        if flags.is_executable and flags.is_hidden:
            issues.append("Hidden executable")
            max_risk = max(max_risk, RiskLevel.HIGH)

        # System file modifications
        if flags.is_system:
            issues.append("System file")
            max_risk = max(max_risk, RiskLevel.LOW)

        # Alternate data streams
        if flags.has_alternate_streams:
            issues.append("Contains alternate data streams")
            max_risk = max(max_risk, RiskLevel.MEDIUM)

        # Macros in documents
        if flags.has_macros:
            issues.append("Contains macros")
            max_risk = max(max_risk, RiskLevel.MEDIUM)

        # Very large files that are executables
        if flags.is_executable:
            try:
                file_size = path_obj.stat().st_size
                if file_size > 50 * 1024 * 1024:  # 50MB
                    issues.append("Unusually large executable")
                    max_risk = max(max_risk, RiskLevel.HIGH)
            except OSError:
                pass
        
        # High entropy (possibly packed/encrypted)
        if flags.entropy is not None:
            if flags.entropy > 7.5:
                issues.append(f"High entropy ({flags.entropy:.2f}) - possibly packed/encrypted")
                max_risk = max(max_risk, RiskLevel.HIGH)
            elif flags.entropy > 7.0:
                issues.append(f"Elevated entropy ({flags.entropy:.2f})")
                max_risk = max(max_risk, RiskLevel.MEDIUM)

        # No issues found
        if not issues:
            return None, []

        return max_risk, issues
        
    def _calculate_entropy(self, path: str, sample_size: int = 65536) -> Optional[float]:
        """
        Calculate Shannon entropy of a file.
        
        Args:
            path: Path to file
            sample_size: Number of bytes to sample (default 64KB)
            
        Returns:
            Entropy value between 0 and 8, or None if error
        """
        try:
            # Read sample from file
            with open(path, 'rb') as f:
                data = f.read(sample_size)
                
            if not data:
                return None
                
            # Count byte frequencies
            byte_counts = [0] * 256
            for byte in data:
                byte_counts[byte] += 1
                
            # Calculate entropy
            entropy = 0.0
            data_len = len(data)
            
            for count in byte_counts:
                if count == 0:
                    continue
                probability = count / data_len
                entropy -= probability * math.log2(probability)
                
            return entropy
            
        except (OSError, PermissionError, IOError):
            return None
