#!/usr/bin/env python3
"""Block source IPs of Critical alerts. Dry run unless --apply is given."""
import csv, ipaddress, subprocess, sys
from datetime import datetime

apply = "--apply" in sys.argv
OFFICE = ipaddress.ip_network("10.0.0.0/8")
ips = set()
for a in csv.DictReader(open("reports/alerts.csv")):
    if a["severity"] == "Critical" and a["source"] != "-":
        ip = ipaddress.ip_address(a["source"])
        if ip not in OFFICE:
            ips.add(str(ip))

for ip in sorted(ips):
    cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if apply:
        subprocess.run(cmd, check=True)
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {'BLOCKED' if apply else 'DRY-RUN'} {ip}: {' '.join(cmd)}"
    print(line)
    with open("reports/response.log", "a") as f:
        f.write(line + "\n")
