#!/usr/bin/env python3
"""NoidaShield mini detection engine. Reads dataset/, writes reports/."""
import csv, html, json, re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

events, alerts = [], []
def lines(name):
    return Path("dataset", name).read_text().splitlines()
def syslog_time(s):
    return datetime.strptime("2026 " + s[:15], "%Y %b %d %H:%M:%S")

for l in lines("auth.log"):
    t = syslog_time(l)
    if m := re.search(r"(Failed|Accepted) password for (\S+) from (\S+)", l):
        events.append((t, m[1], m[2], m[3], l))
    elif "sudo:" in l and "COMMAND=/bin/bash" in l:
        events.append((t, "sudo", "-", "-", l))
    elif "new user:" in l:
        events.append((t, "newuser", "-", "-", l))
for l in lines("access.log"):
    m = re.match(r'(\S+) .*?\[(.{20}).*?"GET (\S+)', l)
    if m and m[3].startswith("/documents/export"):
        events.append((datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S"), "export", "-", m[1], l))
for l in lines("firewall.log"):
    m = re.search(r"DST=(\S+).*BYTES=(\d+)", l)
    if m and int(m[2]) >= 100_000_000:
        events.append((syslog_time(l), "bigtransfer", "-", m[1], l))
for l in lines("windows.json"):
    e = json.loads(l)
    t = datetime.fromisoformat(e["timestamp"]).replace(tzinfo=None)
    if e["event_id"] == "4624" and not e["src_ip"].startswith("10."):
        events.append((t, "extlogin", e["user"], e["src_ip"], l))
    if e["event_id"] == "4104" and re.search(r"(?i)-enc(odedcommand)?\s", e["command"]):
        events.append((t, "powershell", e["user"], e["src_ip"], l))

def alert(t, rule, sev, mitre, name, ip, evidence):
    alerts.append(dict(time=f"{t:%Y-%m-%d %H:%M:%S}", rule=rule, severity=sev,
                       mitre=mitre, name=name, source=ip, evidence=evidence))

def burst(window, t, count, seconds):
    window.append(t)
    window[:] = [x for x in window if t - x <= timedelta(seconds=seconds)]
    return len(window) == count

fails, exports, brute = defaultdict(list), defaultdict(list), {}
SIMPLE = {"sudo": ("R3", "High", "T1548.003", "Root shell through sudo"),
          "newuser": ("R4", "High", "T1136.001", "New local account"),
          "powershell": ("R5", "Critical", "T1059.001", "Encoded PowerShell"),
          "extlogin": ("R7", "Medium", "T1078", "Login from outside office network"),
          "bigtransfer": ("R8", "Critical", "T1048", "Large outbound transfer")}
for t, kind, user, ip, raw in sorted(events):
    if kind == "Failed" and burst(fails[ip], t, 8, 120):
        brute[ip] = t
        alert(t, "R1", "High", "T1110", "SSH brute force", ip, raw)
    elif kind == "Accepted" and ip in brute and t - brute[ip] <= timedelta(minutes=5):
        alert(t, "R2", "Critical", "T1078", "Login success after brute force", ip, raw)
    elif kind == "export" and burst(exports[ip], t, 4, 60):
        alert(t, "R6", "Critical", "T1030", "Bulk document download", ip, raw)
    elif kind in SIMPLE:
        alert(t, *SIMPLE[kind], ip, raw)

out = Path("reports"); out.mkdir(exist_ok=True)
with open(out / "alerts.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=alerts[0].keys()); w.writeheader(); w.writerows(alerts)

def table(head, rows):
    cells = lambda r, c: "".join(f"<{c}>{html.escape(str(v))}</{c}>" for v in r)
    return "<table><tr>" + cells(head, "th") + "</tr>" + "".join("<tr>" + cells(r, "td") + "</tr>" for r in rows) + "</table>"
sev = Counter(a["severity"] for a in alerts)
top = Counter(a["source"] for a in alerts if a["source"] != "-")
cards = "".join(f"<div class=c><b>{v}</b>{k}</div>" for k, v in [("Total alerts", len(alerts)), *sev.items()])
page = f"""<meta charset=utf-8><title>NoidaShield SOC</title><style>
body{{font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}}
.c{{display:inline-block;background:#1e293b;padding:16px 28px;margin:0 8px 8px 0;border-radius:8px}}
.c b{{display:block;font-size:30px;color:#38bdf8}}
table{{border-collapse:collapse;margin-bottom:24px}}td,th{{border:1px solid #334155;padding:6px 12px;text-align:left}}
</style><h1>NoidaShield SOC Dashboard</h1><p>Analyst: Priyadharshini V | Synthetic lab data</p>{cards}
<h2>Severity</h2>{table(["Severity","Count"], sev.most_common())}
<h2>Top sources</h2>{table(["Source IP","Alerts"], top.most_common(5))}
<h2>Timeline</h2>{table(["Time","Rule","Severity","MITRE","Alert","Source"], [list(a.values())[:6] for a in alerts])}"""
(out / "dashboard.html").write_text(page)

for a in alerts:
    print(a["time"][11:], a["rule"], f'{a["severity"]:8}', f'{a["mitre"]:10}', a["name"], a["source"])
print("Total alerts:", len(alerts))
