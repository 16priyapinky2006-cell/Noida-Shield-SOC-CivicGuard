#!/usr/bin/env python3
"""Red vs Blue arena. Red team only rewrites copies of the lab logs: no network traffic."""
import csv, re, shutil, subprocess, sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BAD = "203.0.113.45"

def failed(t, ip):
    return f"Dec  3 {t:%H:%M:%S} egov-srv sshd[5000]: Failed password for operator1 from {ip} port 40000 ssh2"

def red(lines, name):
    if name == "Loud brute force":
        return lines
    kept = [l for l in lines if not ("Failed" in l and BAD in l)]
    for n in range(12):
        if name == "Slow brute force":
            t, ip = datetime(2026, 12, 3, 10, 8) + timedelta(seconds=30 * n), BAD
        else:
            t, ip = datetime(2026, 12, 3, 10, 12) + timedelta(seconds=5 * n), f"198.51.100.{n + 1}"
        kept.append(failed(t, ip))
    return sorted(kept, key=lambda l: l[:15])

def account_rule(lines):
    """Improved blue rule R9: 8 failures on ONE ACCOUNT within 10 minutes, any IP."""
    seen, hits = {}, []
    for l in lines:
        if m := re.search(r"(\d\d:\d\d:\d\d) .*Failed password for (\S+)", l):
            t = datetime.strptime(m[1], "%H:%M:%S")
            w = [x for x in seen.get(m[2], []) if t - x <= timedelta(minutes=10)] + [t]
            seen[m[2]] = w
            if len(w) == 8:
                hits.append(m[2])
    return hits

results = []
for i, name in enumerate(["Loud brute force", "Slow brute force", "Many-IP brute force"]):
    box = ROOT / "sim" / f"round{i + 1}"
    shutil.copytree(ROOT / "dataset", box / "dataset", dirs_exist_ok=True)
    auth = box / "dataset" / "auth.log"
    lines = red(auth.read_text().splitlines(), name)
    auth.write_text("\n".join(lines) + "\n")
    subprocess.run([sys.executable, str(ROOT / "scripts" / "soc.py")], cwd=box, check=True, capture_output=True)
    rules = {a["rule"] for a in csv.DictReader(open(box / "reports" / "alerts.csv"))}
    results.append((name, "R1" in rules, "R2" in rules, bool(account_rule(lines))))

def cell(ok):
    return f"<td class={'ok' if ok else 'no'}>{'DETECTED' if ok else 'EVADED'}</td>"

rows = "".join(f"<tr><td>Round {i}: {n}</td>{cell(a)}{cell(b)}{cell(c)}</tr>" for i, (n, a, b, c) in enumerate(results, 1))
page = f"""<meta charset=utf-8><title>Red vs Blue</title><style>
body{{font-family:sans-serif;background:#0b1020;color:#e5e7eb;padding:32px;max-width:1000px;margin:auto}}
.team{{display:inline-block;width:42%;padding:18px;border-radius:12px;margin-right:2%;vertical-align:top}}
.r{{background:#3f0d16;border:2px solid #ef4444}}.b{{background:#0c2347;border:2px solid #3b82f6}}
table{{width:100%;border-collapse:collapse;margin-top:28px}}td,th{{padding:14px;border:1px solid #334155;text-align:left}}
.ok{{background:#14532d;font-weight:bold}}.no{{background:#7f1d1d;font-weight:bold}}</style>
<h1>NoidaShield: Red Team vs Blue Team</h1><p>Analyst: Priyadharshini V | Safe simulation on synthetic logs</p>
<div class="team r"><h2>Red Team</h2>Changes how the password guessing looks: fast, slow, or spread over many IPs.</div>
<div class="team b"><h2>Blue Team</h2>Original rules R1 and R2, plus improved rule R9 that counts failures per account.</div>
<table><tr><th>Attack</th><th>R1 per IP</th><th>R2 success after R1</th><th>R9 per account (new)</th></tr>{rows}</table>"""
(ROOT / "reports").mkdir(exist_ok=True)
(ROOT / "reports" / "arena.html").write_text(page)
for n, a, b, c in results:
    print(f"{n:22} R1={a!s:5} R2={b!s:5} R9={c}")
