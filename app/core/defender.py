"""
Windows Defender integration for on-demand file scanning.
"""

import os
import subprocess
import threading
import time
from enum import Enum
from typing import Dict, List, Optional, Callable, Tuple
from pathlib import Path


class DefenderStatus(Enum):
    """Status of Defender scan."""
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"
    NOT_AVAILABLE = "not_available"
    SCANNING = "scanning"


class DefenderResult:
    """Result of a Defender scan."""

    def __init__(self, path: str):
        self.path = path
        self.status = DefenderStatus.SCANNING
        self.details: Optional[str] = None
        self.threats_found: List[str] = []
        self.scan_time: Optional[float] = None
        self.error_message: Optional[str] = None

    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return {
            'path': self.path,
            'status': self.status.value,
            'details': self.details,
            'threats_found': self.threats_found,
            'scan_time': self.scan_time,
            'error_message': self.error_message
        }


class WindowsDefender:
    """Interface to Windows Defender for file scanning."""

    def __init__(self):
        self.platform = os.name
        self._available = self._check_availability()

    def is_available(self) -> bool:
        """Check if Windows Defender is available on this system."""
        return self._available and self.platform == 'nt'

    def _check_availability(self) -> bool:
        """Check if MpCmdRun.exe is available."""
        if self.platform != 'nt':
            return False

        # Common Defender installation paths
        defender_paths = [
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe"
        ]

        for path_pattern in defender_paths:
            if Path(path_pattern).exists():
                return True

            # Check with glob for version-specific paths
            try:
                import glob
                matches = glob.glob(path_pattern)
                if matches:
                    return True
            except ImportError:
                pass

        # Try to find via PATH
        try:
            result = subprocess.run(
                ['where', 'MpCmdRun'],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, subprocess.SubprocessError):
            pass

        return False

    def _find_mpcmdrun(self) -> Optional[str]:
        """Find the MpCmdRun.exe executable."""
        if not self.is_available():
            return None

        # Try common paths first
        common_paths = [
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        ]

        for path in common_paths:
            if os.path.exists(path):
                return path

        # Try to find via glob
        try:
            import glob
            pattern = r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe"
            matches = glob.glob(pattern)
            if matches:
                # Return the latest version
                return max(matches, key=os.path.getctime)
        except ImportError:
            pass

        # Try PATH
        try:
            result = subprocess.run(
                ['where', 'MpCmdRun'],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                return result.stdout.strip().split('\n')[0]
        except (subprocess.TimeoutExpired, subprocess.SubprocessError):
            pass

        return None

    def scan_file(self,
                  file_path: str,
                  timeout: int = 30,
                  callback: Optional[Callable[[DefenderResult], None]] = None) -> DefenderResult:
        """
        Scan a single file with Windows Defender.

        Args:
            file_path: Path to file to scan
            timeout: Timeout in seconds
            callback: Callback for progress updates

        Returns:
            DefenderResult with scan outcome
        """
        result = DefenderResult(file_path)

        if not self.is_available():
            result.status = DefenderStatus.NOT_AVAILABLE
            result.error_message = "Windows Defender not available"
            return result

        if not os.path.exists(file_path):
            result.status = DefenderStatus.ERROR
            result.error_message = "File does not exist"
            return result

        mpcmdrun_path = self._find_mpcmdrun()
        if not mpcmdrun_path:
            result.status = DefenderStatus.NOT_AVAILABLE
            result.error_message = "MpCmdRun.exe not found"
            return result

        start_time = time.time()

        try:
            # Run MpCmdRun.exe with scan parameters
            cmd = [
                mpcmdrun_path,
                "-Scan",
                "-ScanType", "3",  # Custom scan
                "-File", file_path,
                "-DisableRemediation"  # Don't try to clean, just report
            ]

            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )

            result.scan_time = time.time() - start_time

            # Parse the output
            result.status, result.details, result.threats_found = self._parse_mpcmdrun_output(
                process.returncode, process.stdout, process.stderr
            )

        except subprocess.TimeoutExpired:
            result.status = DefenderStatus.ERROR
            result.error_message = f"Scan timed out after {timeout} seconds"
        except subprocess.SubprocessError as e:
            result.status = DefenderStatus.ERROR
            result.error_message = f"Scan failed: {str(e)}"
        except Exception as e:
            result.status = DefenderStatus.ERROR
            result.error_message = f"Unexpected error: {str(e)}"

        if callback:
            callback(result)

        return result

    def scan_files_async(self,
                        file_paths: List[str],
                        timeout_per_file: int = 30,
                        progress_callback: Optional[Callable[[str, int, int], None]] = None) -> List[DefenderResult]:
        """
        Scan multiple files asynchronously.

        Args:
            file_paths: List of file paths to scan
            timeout_per_file: Timeout per file in seconds
            progress_callback: Callback with (current_file, completed, total)

        Returns:
            List of DefenderResult objects
        """
        results = []
        total = len(file_paths)

        def scan_worker():
            for i, file_path in enumerate(file_paths):
                result = self.scan_file(file_path, timeout_per_file)
                results.append(result)

                if progress_callback:
                    progress_callback(file_path, i + 1, total)

        thread = threading.Thread(target=scan_worker)
        thread.start()
        thread.join()

        return results

    def _parse_mpcmdrun_output(self,
                              return_code: int,
                              stdout: str,
                              stderr: str) -> Tuple[DefenderStatus, Optional[str], List[str]]:
        """
        Parse MpCmdRun.exe output to determine scan result.

        Args:
            return_code: Process return code
            stdout: Standard output
            stderr: Standard error

        Returns:
            Tuple of (status, details, threats_found)
        """
        # MpCmdRun return codes:
        # 0 = No threats found
        # 2 = Threats found and cleaned
        # 6 = Threats found but not cleaned (with -DisableRemediation)

        combined_output = (stdout + "\n" + stderr).lower()

        if return_code == 0:
            return DefenderStatus.CLEAN, "No threats detected", []
        elif return_code in (2, 6):
            # Extract threat information from output
            threats = self._extract_threats(combined_output)
            if threats:
                return DefenderStatus.INFECTED, f"Threats found: {', '.join(threats)}", threats
            else:
                return DefenderStatus.INFECTED, "Threats detected but details unavailable", ["Unknown threat"]
        else:
            # Other return codes indicate errors
            error_msg = self._extract_error_message(combined_output)
            return DefenderStatus.ERROR, error_msg or "Scan failed with unknown error", []

    def _extract_threats(self, output: str) -> List[str]:
        """Extract threat names from MpCmdRun output."""
        threats = []

        # Look for threat patterns in output
        lines = output.split('\n')
        for line in lines:
            line = line.strip()
            if 'threat' in line.lower() or 'virus' in line.lower() or 'malware' in line.lower():
                # Try to extract threat name
                if ':' in line:
                    threat_part = line.split(':', 1)[1].strip()
                    if threat_part:
                        threats.append(threat_part)

        return threats if threats else []

    def _extract_error_message(self, output: str) -> Optional[str]:
        """Extract error message from MpCmdRun output."""
        lines = output.split('\n')
        for line in lines:
            line = line.strip()
            if 'error' in line.lower() or 'failed' in line.lower():
                return line

        return None

    def get_defender_version(self) -> Optional[str]:
        """Get Windows Defender version."""
        if not self.is_available():
            return None

        mpcmdrun_path = self._find_mpcmdrun()
        if not mpcmdrun_path:
            return None

        try:
            result = subprocess.run(
                [mpcmdrun_path, "-?"] if os.name == 'nt' else [mpcmdrun_path, "--help"],
                capture_output=True,
                text=True,
                timeout=10
            )

            # Extract version from help output
            lines = result.stdout.split('\n')
            for line in lines:
                if 'version' in line.lower():
                    return line.strip()

        except (subprocess.TimeoutExpired, subprocess.SubprocessError):
            pass

        return None
