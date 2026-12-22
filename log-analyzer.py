
#!/usr/bin/env python3

from collections import Counter
import re
import sys

log_file = sys.argv[1]

failed_ips = []

with open(log_file, "r", encoding="utf-8-sig") as file:
    for line in file:
        if "Failed password" in line:
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if match:
                ip = match.group(1)
                failed_ips.append(ip)

ip_counts = Counter(failed_ips)

print("SSH LOG ANALYZER")
print("----------------")

for ip, count in ip_counts.items():
    print(f"{ip}: {count} attempts")

print("----------------")
print(f"Total failed attempts: {len(failed_ips)}")
