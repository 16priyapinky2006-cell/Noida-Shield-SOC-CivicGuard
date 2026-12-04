#!/usr/bin/env python3
"""Synthetic lab logs: normal activity plus one hidden multi-stage attack."""
import base64, json, random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
OUT = Path("dataset"); OUT.mkdir(exist_ok=True)
START = datetime(2026, 12, 3, 9, 0, 0)
BAD = "203.0.113.45"
USERS = ["kumar", "anita", "ravi", "operator1"]
IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14"]
auth, web, fw, win = [], [], [], []

def at(h, m, s=0):
    return START.replace(hour=h, minute=m, second=s)

def add_auth(t, proc, msg):
    auth.append((t, f"{t:%b} {t.day:2d} {t:%H:%M:%S} egov-srv {proc}: {msg}"))

def add_ssh(t, result, user, ip):
    add_auth(t, f"sshd[{random.randint(1000,9999)}]",
             f"{result} password for {user} from {ip} port {random.randint(30000,60000)} ssh2")

def add_web(t, ip, path, size, status=200):
    web.append((t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0530] "GET {path} HTTP/1.1" {status} {size} "-" "Mozilla/5.0"'))

def add_fw(t, src, dst, port, sent):
    fw.append((t, f"{t:%b} {t.day:2d} {t:%H:%M:%S} egov-fw kernel: ALLOW SRC={src} DST={dst} DPT={port} BYTES={sent}"))

def add_win(t, event_id, user, ip="-", command="-"):
    win.append((t, json.dumps({"timestamp": t.isoformat() + "+05:30", "computer": "WIN-RECORDS",
                "event_id": str(event_id), "user": user, "src_ip": ip, "command": command})))

# Normal activity (3 hours)
for _ in range(300):
    t = START + timedelta(seconds=random.randint(0, 3 * 3600))
    i = random.randrange(4)
    add_web(t, IPS[i], random.choice(["/", "/login", "/status", "/apply"]), random.randint(500, 9000))
    if random.random() < 0.25:
        add_ssh(t, "Accepted" if random.random() < 0.9 else "Failed", USERS[i], IPS[i])
    if random.random() < 0.2:
        add_fw(t, IPS[i], "10.0.0.5", 443, random.randint(500, 20000))
    if random.random() < 0.1:
        add_win(t, 4624, USERS[i], IPS[i])

# Hidden attack
for n in range(12):
    add_ssh(at(10, 12, n * 5), "Failed", "operator1", BAD)
add_ssh(at(10, 14, 10), "Accepted", "operator1", BAD)
add_auth(at(10, 17, 5), "sudo", "operator1 : TTY=pts/1 ; PWD=/home/operator1 ; USER=root ; COMMAND=/bin/bash")
add_auth(at(10, 19, 20), "useradd[4321]", "new user: name=svc_backup, UID=1005, GID=1005, home=/home/svc_backup, shell=/bin/bash")
add_win(at(10, 22, 0), 4624, "operator1", BAD)
encoded = base64.b64encode("Write-Host lab-test".encode("utf-16le")).decode()
add_win(at(10, 23, 15), 4104, "operator1", BAD, f"powershell.exe -NoP -EncodedCommand {encoded}")
for n in range(5):
    add_web(at(10, 26, n * 8), BAD, f"/documents/export?batch={n+1}", random.randint(40_000_000, 60_000_000))
add_fw(at(10, 27, 30), "10.0.0.5", BAD, 443, 250_000_000)

for name, rows in [("auth.log", auth), ("access.log", web), ("firewall.log", fw), ("windows.json", win)]:
    rows.sort(key=lambda r: r[0])
    (OUT / name).write_text("\n".join(line for _, line in rows) + "\n")
    print(f"{name}: {len(rows)} lines")
