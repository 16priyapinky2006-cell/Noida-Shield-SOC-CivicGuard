# 🛡️ NoidaShield SOC: Citizen Service Detection & Response

A Blue Team lab project for a fictional Noida e-governance society. It detects a multi-stage attack hidden in server, web, firewall and Windows logs.

> **Note:** All data is synthetic. Splunk, Wazuh and ELK were not deployed because of VM resource limits. `rules/local_rules.xml` is an untested draft.

## Architecture
~~~mermaid
flowchart LR
  A[Linux auth log] --> E[soc.py: 8 rules]
  B[Web access log] --> E
  C[Firewall log] --> E
  D[Windows events] --> E
  E --> F[alerts.csv]
  E --> G[HTML dashboard]
  F --> H[respond.py: IP block]
~~~

## Detection Rules
| ID | Detection | Severity | MITRE |
|----|-----------|----------|-------|
| R1 | SSH brute force | High | T1110 |
| R2 | Login success after brute force | Critical | T1078 |
| R3 | Root shell through sudo | High | T1548.003 |
| R4 | New local account | High | T1136.001 |
| R5 | Encoded PowerShell | Critical | T1059.001 |
| R6 | Bulk document download | Critical | T1030 |
| R7 | Login from outside office network | Medium | T1078 |
| R8 | Large outbound transfer | Critical | T1048 |

## Attack Timeline (03 Dec 2026)
10:12 brute force → 10:14 login → 10:17 root shell → 10:19 new account → 10:22 Windows login → 10:23 PowerShell → 10:26 document export → 10:27 250 MB outbound

## How to Run
~~~bash
python3 scripts/generate_logs.py
python3 scripts/soc.py
python3 scripts/respond.py                # dry run
sudo python3 scripts/respond.py --apply   # block the IP
~~~

## Screenshots
### Dashboard
![Dashboard](screenshots/02_dashboard_Priyadharshini.png)
### Attack Evidence
![Evidence](screenshots/01_attack_evidence_Priyadharshini.png)
### IP Block
![IP block](screenshots/03_ip_block_Priyadharshini.png)

## Limitations
- Batch analysis, not real-time monitoring
- Slow or multi-IP password guessing can evade R1 and R2

**Author:** Priyadharshini V
