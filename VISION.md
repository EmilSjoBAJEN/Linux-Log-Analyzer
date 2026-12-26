# VISION.md

## Project Vision

Linux Log Analyzer aims to provide a lightweight and easy-to-use tool for analyzing Linux authentication logs and identifying potentially suspicious SSH login activity.

The goal is to make basic log analysis accessible for students, cybersecurity learners, and system administrators.

## Problem

Authentication logs can contain large amounts of information. Manually reviewing these logs makes it difficult to identify repeated failed login attempts and potentially suspicious activity.

## Target Users

- Cybersecurity students.
- Linux system administrators.
- Security analysts and blue-team learners.

## Current Capabilities

- Detect failed SSH password attempts.
- Extract and group source IP addresses.
- Count failed login attempts per IP.
- Parse authentication log timestamps.
- Handle UTF-8 BOM.
- Detect at least 5 failed attempts within a rolling 60-second window.
- Export analysis reports to text files.
- Run on Windows and Linux.

## Future Improvements

Possible future improvements include:

- Configurable detection thresholds and time windows.
- Support for IPv6 addresses.
- JSON and CSV report exports.
- Improved timestamp and timezone handling.
- Support for additional log formats.
- Automated unit tests.
- Improved reporting and severity levels.

## Project Limitations

- The tool currently focuses on SSH failed password attempts.
- Yearless timestamps are assigned the current year.
- Detection results indicate potentially suspicious activity and do not prove malicious intent.
- The tool does not automatically block IP addresses.

## Security and Privacy

Log files may contain sensitive information.

The analyzer processes files locally and does not upload log data to external services.

Users should only analyze logs they are authorized to access.

## Long-Term Goal

The long-term goal is to develop the project into a more flexible educational log analysis tool that helps users understand authentication activity and basic security monitoring.