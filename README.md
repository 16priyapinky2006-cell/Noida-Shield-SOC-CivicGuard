# 🛡️ NoidaShield SOC: Citizen Service Detection & Response

Mini SOC lab for a fictional Noida e-governance society.

**Status:** 🚧 In progress

## Planned Architecture
~~~mermaid
flowchart LR
  A[Linux auth logs] --> W[Wazuh Manager]
  B[Web server logs] --> W
  C[Firewall logs] --> W
  D[Windows events] --> W
  W --> I[Wazuh Indexer] --> S[SOC Dashboard]
  W --> R[Automated IP Block]
~~~
