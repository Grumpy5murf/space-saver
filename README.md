# Space Saver

A modern desktop application for scanning hard drives, identifying large files and potential security issues, and managing backups. Built with Python and PySide6.

> **⚠️ WARNING: DRAFT VERSION**  
> This is basically a draft. Nothing is properly tested and probably nothing works. Use at your own risk. This software is provided as-is with no guarantees of functionality, reliability, or safety.

## Features

### Core Scanning

- **Fast Directory Scanning**: Multi-threaded scanning with configurable depth and filtering
- **Size Analysis**: Displays files and folders sorted by size with automatic folder size aggregation
- **Include/Exclude Patterns**: Gitignore-style pattern matching for selective scanning
- **Metadata Analysis**: Extracts file metadata, permissions, and modification times

### Security Features

- **Heuristic Analysis**: Detects suspicious files based on:
  - Double extensions (e.g., `file.txt.exe`)
  - Executables in user directories
  - Hidden or system files
  - Files with macros (Office documents)
  - Alternate data streams (Windows)
- **Windows Defender Integration**: On-demand virus scanning of selected files
- **Risk Level Classification**: Low/Medium/High risk indicators

### File Management

- **Safe Deletion**: Move files to Recycle Bin with confirmation
- **Permanent Deletion**: Secure file removal with additional safety checks
- **Reveal in Explorer**: Quickly locate files in your file manager

### Backup & Archiving

- **Mirror Copy**: Exact directory duplication with incremental updates
- **Zip Archive**: Compressed backups with timestamping and relative paths
- **Preview Mode**: Dry-run capability to review backup operations
- **Selective Backup**: Include/exclude patterns for targeted archiving

### Windows Cleanup

- **AppData Scanning**: Analyze Roaming, Local, and LocalLow directories
- **Smart Detection**: Identify orphaned applications and stale data
- **Safety Classification**: Flag safe vs. caution items for cleanup
- **Selective Deletion**: Choose specific applications to clean up

### Snapshot & Comparison

- **Automatic Snapshots**: Save scan results for later comparison
- **Snapshot Diff**: Compare any two scans to see what changed
- **Directory Comparison**: Compare different directories for sync operations
- **Change Tracking**: Track additions, deletions, and modifications over time

### Scheduled Backups

- **Automated Backups**: Schedule backups using cron-like triggers
- **Multiple Frequencies**: Daily, weekly, monthly, or custom schedules
- **Background Execution**: Backups run automatically in the background
- **Schedule Management**: Create, update, and delete backup schedules
- **Run History**: Track backup execution history and status

### Data Export

- **CSV Export**: Export scan results and comparisons to CSV format
- **JSON Export**: Export data in structured JSON format
- **Comparison Reports**: Export diff results with detailed change information

### Storage Visualizations

- **Pie Chart**: Visualize storage distribution by file type or directory
- **Bar Chart**: Compare sizes across different categories
- **Tree Map**: Hierarchical visualization of storage usage
- **Interactive**: Click on visualization elements to navigate to files

### System Storage Analysis

- **Drive Information**: Analyze disk usage across all drives
- **Temp Directory Scanning**: Identify temporary files and directories
- **Recycle Bin Analysis**: Check Recycle Bin size and contents
- **Common Locations**: Quick access to common storage locations

### Directory Synchronization

- **Two-Way Sync**: Synchronize directories with conflict resolution
- **Preview Mode**: Preview sync operations before execution
- **Conflict Resolution**: Multiple strategies for handling conflicts
- **Selective Sync**: Include/exclude patterns for targeted synchronization

### User Interface

- **macOS-like Design**: Clean, modern interface with subtle styling
- **Tree View**: Hierarchical display of files and folders
- **Tabbed Interface**: Organized views for scanning, snapshots, and comparisons
- **Responsive**: Handles large directory trees efficiently
- **Log Panel**: Real-time logging and status updates
- **Visualization Widgets**: Interactive charts and graphs for data analysis

## Installation

> **Note**: This is a draft version. Installation may fail, dependencies may be incomplete, and the application may not run properly.

### Requirements

- Python 3.11+
- Windows (primary target), with Linux/macOS support

### Dependencies

```bash
pip install -r requirements.txt
```

Required packages:

- PySide6: Qt6-based GUI framework
- send2trash: Safe file deletion to recycle bin
- pathspec: Gitignore-style pattern matching
- psutil: System and process utilities
- apscheduler: Background task scheduling for automated backups
- pyqtgraph: Visualization and charting library (optional, for visualizations)

### Optional Dependencies

For Windows Defender integration:

- Windows Defender must be installed and available

## Usage

Space Saver provides multiple specialized tools through its tabbed interface:

- **Scan Results**: Main scanning and file analysis
- **Snapshots**: Save and compare scan results over time
- **Compare & Sync**: Compare different directories
- **Backup**: Create mirror copies or zip archives
- **Windows Cleanup**: Clean up AppData directories

### Basic Scanning

1. **Select Directory**: Click "Browse..." to choose the directory to scan
2. **Configure Filters** (optional):
   - **Include patterns**: Only scan files matching these patterns
   - **Exclude patterns**: Skip files matching these patterns
   - **Mode**: Choose whether patterns are for inclusion or exclusion
3. **Set Options**:
   - Follow symbolic links
   - Compute file hashes (slower but enables duplicate detection)
4. **Start Scan**: Click "Start Scan" and wait for completion

### Understanding Results

The main view shows a tree of files and folders with columns:

- **Name**: File or folder name
- **Type**: File extension or "Folder"
- **Size**: File size or total folder contents
- **Items**: Number of items in folder
- **Flags**: Security indicators (SYS=system, HID=hidden, RO=read-only, etc.)
- **Modified**: Last modification time

### Security Analysis

Files are automatically flagged for potential issues:

- **Low Risk**: System files, hidden files
- **Medium Risk**: Executables in user directories, double extensions
- **High Risk**: Large executables, hidden executables

### File Operations

Select one or more items and use the action buttons:

- **Delete to Recycle Bin**: Safe deletion with undo capability
- **Permanently Delete**: Irreversible deletion with confirmation
- **Scan with Defender**: Check selected files with Windows Defender
- **Reveal in Explorer**: Open file location in file manager

### Snapshots

Scans are automatically saved as snapshots for later comparison:

1. **View Snapshots**: Go to the "Snapshots" tab
2. **Load Snapshot**: Select a snapshot and click "Load Snapshot"
3. **Compare Snapshots**: Select two snapshots and click "Compare Snapshots"
4. **Delete Snapshot**: Remove old snapshots to save space

### Directory Comparison

Compare different directories for synchronization:

1. **Go to Compare Tab**: Select the "Compare & Sync" tab
2. **Set Directories**: Choose source and destination directories
3. **Compare**: Click "Compare Directories" to see differences
4. **Review Results**: Added [+], removed [-], and modified [M] files are shown

## Backup Features

Space Saver includes powerful backup capabilities with both mirror copy and zip archive modes.

### Backup Modes

#### Mirror Copy Mode

Creates an exact copy of the source directory in the destination:

- **Copy**: Files that exist in source but not destination
- **Update**: Files that exist in both but source is newer
- **Skip**: Files that exist in both and are identical
- **Delete**: Files in destination but not source (optional)

#### Zip Archive Mode

Creates a compressed zip file containing all source files:

- **Timestamped Archives**: Each backup gets a unique filename with date/time
- **Relative Paths**: Files stored with paths relative to source directory
- **Compression**: Uses ZIP_DEFLATED for efficient storage

### Using Backups

1. **Configure Source & Destination**:

   - Select source directory to backup
   - Choose destination directory (for mirror) or file location (for zip)

2. **Set Backup Mode**:

   - **Mirror Copy**: Maintains exact directory structure
   - **Zip Archive**: Creates single compressed file

3. **Apply Filters** (optional):

   - Include patterns: Only backup matching files
   - Exclude patterns: Skip matching files
   - Use gitignore-style syntax

4. **Preview First**:

   - Click "Preview Backup" to see what will happen
   - Review the summary and action list
   - Dry run is enabled by default for safety

5. **Run Backup**:
   - Click "Run Backup" to execute
   - Monitor progress in status bar
   - Review results when complete

### Backup Safety Features

- **Dry Run Mode**: Preview operations without making changes
- **Progress Tracking**: Real-time progress with cancel support
- **Disk Space Check**: Verifies sufficient space before zip creation
- **Confirmation Dialogs**: Multiple confirmations for destructive operations

## Windows Cleanup (AppData)

Clean up unused application data that accumulates in Windows AppData directories.

### AppData Locations

- **Roaming** (`%APPDATA%`): User-specific settings that roam with profile
- **Local** (`%LOCALAPPDATA%`): Machine-specific data, larger files
- **LocalLow** (`%USERPROFILE%\AppData\LocalLow`): Low-privilege application data

### Cleanup Process

1. **Select Scope**:

   - Choose which AppData directories to scan
   - All three are enabled by default

2. **Scan AppData**:

   - Click "Scan AppData" to analyze directories
   - Scans each application folder for size and metadata

3. **Review Results**:
   - **Application**: Software name
   - **Size**: Total disk space used
   - **Last Modified**: When data was last changed
   - **Flags**: Safety and recommendation indicators

### Safety Indicators

#### Safe to Delete

- **Safe**: Generally safe to remove (browsers, media players, utilities)
- **Large**: Directory exceeds 50MB threshold
- **Orphaned**: Application no longer installed on system
- **Stale**: No modifications in over a year

#### Use Caution

- **Caution**: May affect application functionality
- System components, critical software, security applications

### Cleanup Actions

1. **Select Items**:

   - Checkboxes auto-select safe items
   - Use "Select All" or manually choose items
   - Review flags before proceeding

2. **Delete Options**:

   - **Delete to Recycle Bin**: Safe removal with undo capability
   - **Permanently Delete**: Irreversible removal (use with caution)

3. **Confirmation**:
   - Multiple confirmation dialogs for safety
   - Size warnings for large operations
   - Final confirmation for permanent deletion

### Cleanup Safety Features

- **Smart Selection**: Automatically suggests safe deletions
- **Application Detection**: Identifies orphaned vs. active applications
- **Size Warnings**: Alerts for large deletion operations
- **Recycle Bin**: Default to recoverable deletions
- **Progress Tracking**: Shows deletion progress and results

## Pattern Syntax

Space Saver uses gitignore-style patterns for include/exclude rules:

```
# Exact matches
file.txt
folder/

# Wildcards
*.log
temp.*
docs/*/file.txt

# Recursive
**/*.tmp
images/**/*.jpg

# Negation (exclude)
!important.txt

# Comments
# This is a comment
```

## Building from Source

### Development Setup

```bash
# Clone repository
git clone <repository-url>
cd space-saver

# Install dependencies
pip install -r requirements.txt

# Run application
python app/main.py
```

### Building Executable

```bash
# Install PyInstaller
pip install pyinstaller

# Build executable
pyinstaller space_saver.spec

# Find executable in dist/Space Saver/ directory
```

## Architecture

```
app/
├── main.py                 # Application entry point
├── ui/
│   ├── main_window.py      # Main UI window
│   ├── models.py           # Qt data models
│   ├── log_panel.py        # Logging and status panel
│   ├── visualizations.py   # Storage visualization widgets
│   └── styles/
│       └── mac.qss         # macOS-like styling
├── core/
│   ├── scanner.py          # Fast file scanning
│   ├── metadata.py         # File analysis & heuristics
│   ├── defender.py         # Windows Defender integration
│   ├── cache.py            # SQLite snapshot storage
│   ├── diff.py             # Comparison engine
│   ├── sync.py             # Directory synchronization
│   ├── backup.py           # Backup and archiving engine
│   ├── cleanup.py          # Windows AppData cleanup
│   ├── scheduler.py        # Automated backup scheduling
│   └── exporters.py        # Data export (CSV, JSON)
└── utils/
    └── patterns.py         # Include/exclude pattern matching
```

## Security Considerations

- **Safe Deletion**: Default action moves files to Recycle Bin
- **Confirmation Dialogs**: Multiple confirmations for destructive operations
- **Permission Checks**: Respects file system permissions
- **Error Handling**: Graceful handling of access denied errors
- **No Auto-Delete**: No automatic file deletion without user consent

## Performance

- **Multi-threaded Scanning**: Parallel directory processing
- **Lazy Loading**: Tree view loads data on demand
- **Memory Efficient**: Streams large directory trees
- **Configurable Depth**: Limit scan depth for faster results

## Limitations

- **Windows Defender**: Only available on Windows with Defender installed
- **Recycle Bin**: Requires `send2trash` package for cross-platform support
- **Large Directories**: Very large directory trees may take time to scan
- **File Permissions**: Cannot scan files without read access

## Contributing

> **Note**: This is a draft version. The codebase is incomplete and untested. Contributions are welcome, but be aware that the code may not work as expected.

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable (though testing infrastructure may not exist)
5. Submit a pull request

## License

[Add your license here]

## Support

For issues and questions:

- Check the troubleshooting section below
- Open an issue on GitHub
- Include system information and error messages

## Troubleshooting

### Common Issues

**Scan fails with permission errors**

- Run as administrator on Windows
- Check antivirus software isn't blocking the scan
- Some system directories cannot be scanned

**Windows Defender not available**

- Ensure Windows Defender is installed and up to date
- Check Windows Security settings
- Some Windows editions may not include Defender

**Application won't start**

- Verify Python 3.11+ is installed
- Check all dependencies are installed: `pip install -r requirements.txt`
- Try running from command line: `python app/main.py`

**Slow scanning**

- Use exclude patterns to skip unnecessary directories
- Disable hash computation for faster scans
- Consider scanning smaller directory trees

### Debug Mode

Run with debug output:

```bash
python app/main.py --debug
```
