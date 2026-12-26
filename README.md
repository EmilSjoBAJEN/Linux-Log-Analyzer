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
- Detect repeated failed login attempts within a rolling 60-second window.
- Export analysis reports to a text file.

## Flowchart

![Linux Log Analyzer Flowchart](docs/flowchart.png)

## Screenshot

Example of Linux Log Analyzer running:

![Linux Log Analyzer Screenshot](docs/screenshot.png)

## Timestamp Handling

Linux authentication logs commonly use timestamps without a year, for example:

`Dec 16 09:00:01`

The analyzer automatically adds the current year when converting timestamps into datetime objects.

**Limitation:** All timestamps are assigned the current year. Older log files or logs containing entries from multiple years may therefore receive incorrect dates.

Invalid or missing timestamps are reported, while the analyzer continues processing the remaining log entries.

## Requirements

- Python 3.8 or newer.
- Windows or Linux operating system.
- No external Python packages are required.

## Environment Verification

The program checks the runtime environment before starting the analysis.

- Verifies that Python 3.8 or newer is installed.
- Verifies that the operating system is Windows or Linux.
- Checks file access when reading the log file.
- Handles file system errors when saving reports.

## Usage

### Installation

Clone the repository:

```bash
git clone https://github.com/EmilSjoBAJEN/Linux-Log-Analyzer.git
cd Linux-Log-Analyzer
```

### Windows PowerShell

Run analysis in the terminal:

```powershell
python .\log-analyzer.py .\sample-auth.log
```

Save the report to a file:

```powershell
python .\log-analyzer.py .\sample-auth.log --output rapport.txt
```

The short flag can also be used:

```powershell
python .\log-analyzer.py .\sample-auth.log -o rapport.txt
```

Display help:

```powershell
python .\log-analyzer.py --help
```

Display version:

```powershell
python .\log-analyzer.py --version
```

### Linux

Run analysis in the terminal:

```bash
python3 log-analyzer.py sample-auth.log
```

Save the report to a file:

```bash
python3 log-analyzer.py sample-auth.log --output rapport.txt
```

Display help:

```bash
python3 log-analyzer.py --help
```

Display version:

```bash
python3 log-analyzer.py --version
```

## Command-Line Arguments

| Argument | Description |
|---|---|
| `--help` | Displays information about available arguments and usage. |
| `--version` | Displays the current program version. |
| `-o`, `--output` | Saves the analysis report to a specified text file. |

The log file path is a required positional argument.

Example:

```powershell
python .\log-analyzer.py .\sample-auth.log --output report.txt
```

## Error Handling

- Returns exit code `1` if the log file cannot be found.
- Returns exit code `1` if the report cannot be saved.
- Reports invalid or missing timestamps without stopping the analysis.
- Reports unsupported operating systems or Python versions.

## Project Status

Functional prototype.