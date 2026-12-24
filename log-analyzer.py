
#!/usr/bin/env python3

from datetime import datetime, timedelta
import re
import sys

if len(sys.argv) < 2:
    print("Fel: Ange sökväg till en loggfil (t.ex. python log-analyzer.py sample-auth.log)", file=sys.stderr)
    sys.exit(1)

log_file = sys.argv[1]

# Store timestamps separately for each IP address
failed_attempts = {}

try:
    with open(log_file, "r", encoding="utf-8-sig") as file:
    for line in file:
        if "Failed password" in line:

            timestamp = None

            # Extract timestamp from log line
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
                    print(f"Invalid timestamp: {timestamp_text}")

            else:
                print("Missing timestamp in log entry")

            # Extract IP address
            ip_match = re.search(
                r"from (\d+\.\d+\.\d+\.\d+)",
                line
            )

            # Store timestamp under corresponding IP
            if ip_match and timestamp is not None:
                ip = ip_match.group(1)

                if ip not in failed_attempts:
                    failed_attempts[ip] = []

                failed_attempts[ip].append(timestamp)
except FileNotFoundError:
    print(f"Fel: Loggfilen '{log_file}' kunde inte hittas.", file=sys.stderr)
    sys.exit(1)


# Count failed attempts per IP
ip_counts = {
    ip: len(timestamps)
    for ip, timestamps in failed_attempts.items()
}

total_attempts = sum(ip_counts.values())


# Detect repeated failures within a rolling 60-second window
window_duration = timedelta(seconds=60)
threshold = 5

suspicious_ips = {}

for ip, timestamps in failed_attempts.items():

    # Sort timestamps chronologically
    timestamps.sort()

    left = 0
    max_attempts = 0

    for right in range(len(timestamps)):

        # Move the start of the window forward
        # while the time difference is greater than 60 seconds
        while timestamps[right] - timestamps[left] > window_duration:
            left += 1

        # Count attempts inside the current window
        attempts_in_window = right - left + 1

        if attempts_in_window > max_attempts:
            max_attempts = attempts_in_window

    # Flag IP if threshold is reached
    if max_attempts >= threshold:
        suspicious_ips[ip] = max_attempts


# Display results
print("\nSSH LOG ANALYZER")
print("----------------")

for ip, count in ip_counts.items():
    print(f"{ip}: {count} attempts")

print("----------------")
print(f"Total failed attempts: {total_attempts}")

print("\nSUSPICIOUS IP ADDRESSES")
print("----------------")

if suspicious_ips:
    for ip, count in suspicious_ips.items():
        print(
            f"[WARNING] {ip}: {count} failed attempts "
            f"within 60 seconds"
        )
else:
    print("No suspicious activity detected.")
