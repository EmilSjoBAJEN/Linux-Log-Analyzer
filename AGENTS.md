# AGENTS.md

## Project Overview

Linux Log Analyzer is a Python-based tool for analyzing Linux authentication logs and detecting repeated failed SSH login attempts.

The project is intended for educational purposes and cybersecurity learning.

## Environment

- Python 3.8 or newer.
- Supported operating systems: Linux and Windows.
- Standard Python libraries only.
- Main program: `log-analyzer.py`.

## Main Features

- Detect failed SSH password attempts.
- Extract and group source IP addresses.
- Parse authentication log timestamps.
- Handle UTF-8 BOM.
- Detect at least 5 failed attempts within a rolling 60-second window.
- Export reports to text files.

## Development Guidelines

- Keep the code readable and maintainable.
- Use descriptive function and variable names.
- Avoid unnecessary external dependencies.
- Preserve Windows and Linux compatibility.
- Do not silently change detection thresholds or behavior.

## Error Handling

- Provide clear error messages.
- Use appropriate exit codes.
- Handle missing files and file access errors.
- Handle invalid timestamps without crashing.

## Security Guidelines

- Never commit passwords, tokens, credentials, or private logs.
- Use synthetic sample logs for testing.
- Do not upload authentication logs to external services.
- Only analyze logs when authorized.
- Do not introduce automatic blocking or destructive actions.

## Testing

Test changes using:

- `sample-auth.log`
- `sample-invalid-timestamps.log`
- `sample-no-bom.log`
- Missing input files.
- Invalid output paths.
- `--help` and `--version`.

Verify that existing functionality continues to work after changes.

## Git Workflow

- Review changes before committing.
- Use descriptive commit messages.
- Explain what was changed and how it was tested.
- Do not push or merge changes without user approval.