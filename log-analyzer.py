
#!/usr/bin/env python3

from collections import Counter
from datetime import datetime
import re
import sys


log_file = sys.argv[1]

failed_ips = []
timestamps = []

with open(log_file, "r", encoding="utf-8-sig") as file:
    for line in file:
        if "Failed password" in line:

            # Extract the timestamp from the log line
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

                    timestamps.append(timestamp)

                    print(f"Parsed timestamp: {timestamp}")

                except ValueError:
                    print(f"Invalid timestamp: {timestamp_text}")

            else:
                print("Missing timestamp in log entry")

            # Extract the IP address from the log line
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if match:
                ip = match.group(1)
                failed_ips.append(ip)

print(f"Stored timestamps: {len(timestamps)}")

ip_counts = Counter(failed_ips)

print("SSH LOG ANALYZER")
print("----------------")

for ip, count in ip_counts.items():
    print(f"{ip}: {count} attempts")

print("----------------")
print(f"Total failed attempts: {len(failed_ips)}")
