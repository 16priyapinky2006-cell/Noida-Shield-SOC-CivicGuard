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
body{{font-family:'DejaVu Sans',sans-serif;color:#dbeafe;margin:0;padding:28px 40px;background-color:#050b18;
background-image:linear-gradient(#0e2a4a55 1px,transparent 1px),linear-gradient(90deg,#0e2a4a55 1px,transparent 1px);background-size:32px 32px}}
h1{{margin:0;padding:20px 24px;border:1px solid #1d4ed8;border-left:8px solid #38bdf8;border-radius:10px;background:linear-gradient(90deg,#0b2a5b,#071226);letter-spacing:1px}}
h1:before{{content:"\\1F6E1  "}}h2{{color:#38bdf8;font-size:17px;text-transform:uppercase;letter-spacing:2px;margin:22px 0 8px}}
p{{color:#7dd3fc}}p:after{{content:"  |  BLUE TEAM: Detection and Response";font-weight:bold}}
.c{{display:inline-block;min-width:150px;background:#0a1730;border:1px solid #1d4ed8;border-top:4px solid #38bdf8;padding:14px 22px;margin:0 12px 8px 0;border-radius:10px;box-shadow:0 0 18px #1d4ed855}}
.c b{{display:block;font-size:34px;color:#38bdf8}}
table{{border-collapse:collapse;min-width:380px;background:#081226}}
th{{background:#0b2a5b;color:#7dd3fc}}td,th{{border:1px solid #1e3a8a;padding:7px 16px;text-align:left}}
tr:nth-child(even) td{{background:#0c1a36}}
</style><h1>NoidaShield Security Operations Centre</h1><p>Analyst: Priyadharshini V | Synthetic lab data</p>{cards}
<h2>Severity</h2>{table(["Severity","Count"], sev.most_common())}
<h2>Top sources</h2>{table(["Source IP","Alerts"], top.most_common(5))}
<h2>Timeline</h2>{table(["Time","Rule","Severity","MITRE","Alert","Source"], [list(a.values())[:6] for a in alerts])}"""
(out / "dashboard.html").write_text(page)

for a in alerts:
    print(a["time"][11:], a["rule"], f'{a["severity"]:8}', f'{a["mitre"]:10}', a["name"], a["source"])
print("Total alerts:", len(alerts))
