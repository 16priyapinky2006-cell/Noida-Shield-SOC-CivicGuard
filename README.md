# 🛡️ NoidaShield SOC: Citizen Service Detection & Response

Blue Team project: Python detection engine with 4 log sources, 8 rules, dashboard, MITRE ATT&CK timeline and IP blocking.

**Note:** Data is synthetic. Wazuh was not deployed (VM resource limits); `rules/local_rules.xml` is an untested draft.

## Run
~~~bash
python3 scripts/generate_logs.py
python3 scripts/soc.py
python3 scripts/respond.py   # dry run
~~~

![Dashboard](screenshots/02_dashboard_Priyadharshini.png)
