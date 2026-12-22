
# Linux Log Analyzer

## About
A Python-based tool for analyzing Linux authentication logs and detecting failed SSH login attempts.

## Features
- Detect failed SSH login attempts.
- Extract source IP addresses.
- Count failed login attempts per IP address.
- Extract timestamps from log entries.
- Convert timestamps into Python datetime objects.
- Handle invalid or missing timestamps without crashing.
- Handle UTF-8 BOM when reading log files.

## Timestamp Handling
Linux authentication logs commonly use timestamps without a year, for example:

`Dec 16 09:00:01`

The analyzer automatically adds the current year when converting timestamps into datetime objects.

**Limitation:** All timestamps are assigned the current year. Older log files or logs containing entries from multiple years may therefore receive incorrect dates.

Invalid or missing timestamps are reported, while the analyzer continues processing the remaining log entries.

## Requirements
- Python 3

## Usage

### Windows PowerShell
```powershell
python .\log-analyzer.py .\sample-auth.log
```

### Linux
```bash
python3 log-analyzer.py sample-auth.log
```

## Project Status
Early development.
