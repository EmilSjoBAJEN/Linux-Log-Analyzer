
#!/usr/bin/env python3

from datetime import datetime, timedelta
import argparse
import re
import sys


def verify_environment():
    """Verify that the script runs in a supported environment."""

    # Check Python version
    if sys.version_info < (3, 8):
        print(
            "Error: Python 3.8 or newer is required.",
            file=sys.stderr
        )
        sys.exit(1)

    # Check supported operating systems
    if sys.platform not in ("linux", "win32"):
        print(
            f"Error: Unsupported operating system: {sys.platform}",
            file=sys.stderr
        )
        sys.exit(1)


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Analyze Linux authentication logs for failed SSH login attempts."
    )

    parser.add_argument(
        "--version",
        action="version",
        version="Linux Log Analyzer 1.0.0"
    )

    parser.add_argument(
        "log_file",
        help="Path to the authentication log file."
    )

    parser.add_argument(
        "-o",
        "--output",
        help="Save the analysis report to a file."
    )

    return parser.parse_args()


def analyze_log(log_file):
    failed_attempts = {}

    try:
        with open(log_file, "r", encoding="utf-8-sig") as file:
            for line in file:
                if "Failed password" in line:
                    timestamp = None

                    timestamp_match = re.search(
                        r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})",
                        line
                    )

                    if timestamp_match:
                        timestamp_text = timestamp_match.group(1)

                        try:
                            current_year = datetime.now().year

                            timestamp = datetime.strptime(
                                f"{current_year} {timestamp_text}",
                                "%Y %b %d %H:%M:%S"
                            )

                        except ValueError:
                            print(
                                f"Invalid timestamp: {timestamp_text}",
                                file=sys.stderr
                            )
                    else:
                        print(
                            "Missing timestamp in log entry",
                            file=sys.stderr
                        )

                    ip_match = re.search(
                        r"from (\d+\.\d+\.\d+\.\d+)",
                        line
                    )

                    if ip_match and timestamp is not None:
                        ip = ip_match.group(1)

                        if ip not in failed_attempts:
                            failed_attempts[ip] = []

                        failed_attempts[ip].append(timestamp)

    except FileNotFoundError:
        print(
            f"Error: Log file '{log_file}' could not be found.",
            file=sys.stderr
        )
        sys.exit(1)

    except PermissionError:
        print(
            f"Error: Permission denied when reading '{log_file}'.",
            file=sys.stderr
        )
        sys.exit(1)

    except OSError as error:
        print(
            f"Error: Could not read log file: {error}",
            file=sys.stderr
        )
        sys.exit(1)

    return failed_attempts


def generate_report(failed_attempts):
    ip_counts = {
        ip: len(timestamps)
        for ip, timestamps in failed_attempts.items()
    }

    total_attempts = sum(ip_counts.values())

    window_duration = timedelta(seconds=60)
    threshold = 5

    suspicious_ips = {}

    for ip, timestamps in failed_attempts.items():
        timestamps = sorted(timestamps)

        left = 0
        max_attempts = 0

        for right in range(len(timestamps)):
            while timestamps[right] - timestamps[left] > window_duration:
                left += 1

            attempts_in_window = right - left + 1

            if attempts_in_window > max_attempts:
                max_attempts = attempts_in_window

        if max_attempts >= threshold:
            suspicious_ips[ip] = max_attempts

    report = []

    report.append("SSH LOG ANALYZER")
    report.append("----------------")

    for ip, count in ip_counts.items():
        report.append(f"{ip}: {count} attempts")

        for timestamp in failed_attempts[ip]:
            report.append(
                f"  - {timestamp.strftime('%Y-%m-%d %H:%M:%S')}"
            )

    report.append("----------------")
    report.append(f"Total failed attempts: {total_attempts}")

    report.append("")
    report.append("SUSPICIOUS IP ADDRESSES")
    report.append("----------------")

    if suspicious_ips:
        for ip, count in suspicious_ips.items():
            report.append(
                f"[WARNING] {ip}: {count} failed attempts "
                f"within 60 seconds"
            )
    else:
        report.append("No suspicious activity detected.")

    return "\n".join(report) + "\n"


def main():
    verify_environment()

    args = parse_arguments()

    failed_attempts = analyze_log(args.log_file)
    report = generate_report(failed_attempts)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as file:
                file.write(report)

            print(f"Report successfully saved to: {args.output}")

        except OSError as error:
            print(
                f"Error: Could not save report: {error}",
                file=sys.stderr
            )
            sys.exit(1)
    else:
        print(report, end="")


if __name__ == "__main__":
    main()
