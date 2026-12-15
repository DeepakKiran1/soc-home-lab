# Home SOC Lab: SIEM Monitoring, IDS & Detection Engineering

A hands-on Security Operations Center (SOC) lab built with **Wazuh (SIEM/EDR)**, **Suricata IDS**, **Ubuntu**, and **Kali Linux** to simulate real-world attacks, engineer custom MITRE ATT&CK detection rules, investigate alerts, and automate triage with Python.

## Lab Architecture

    +-----------------------+        SSH / Nmap / Hydra        +---------------------------+
    |   kali-attacker       | ------------------------------>  |   ubuntu-endpoint         |
    |   192.168.64.5        |                                  |   192.168.64.7            |
    |   (Kali Linux ARM64)  |                                  |   - Wazuh Agent           |
    +-----------------------+                                  |   - Suricata IDS (enp0s1) |
                                                               +-------------+-------------+
                                                                             |
                                                            Host Logs (/var/log/auth.log)
                                                            & Suricata (eve.json) :1514
                                                                             |
                                                                             v
                                                               +---------------------------+
                                                               |   wazuh-server            |
                                                               |   192.168.64.6            |
                                                               |   - Wazuh Manager/Indexer |
                                                               |   - Wazuh Dashboard       |
                                                               |   - Python Alert Enricher |
                                                               +---------------------------+

## Key Components
- **SIEM & EDR:** Wazuh 4.14.11 (`wazuh-server`, Ubuntu 24.04.5 LTS ARM64)
- **Monitored Endpoint + Network IDS:** `ubuntu-endpoint` running the Wazuh Agent and Suricata 8.0.8 (`eve.json` JSON log forwarding)
- **Attacker Machine:** Kali Linux ARM64 (`nmap`, `hydra`)
- **Virtualization:** UTM on Apple Silicon

## Custom Detection Rules (MITRE ATT&CK)
Defined in `detection-rules/local_rules.xml`:

| Rule ID | Level | Description | MITRE ATT&CK |
| :--- | :---: | :--- | :--- |
| `100101` | 10 | New local user account created on Linux endpoint | `T1136.001` |
| `100102` | 8 | `sudo` command executed on endpoint | `T1548.003` |
| `100103` | 10 | Suricata detected network scan or reconnaissance | `T1046` |

## Incident Reports
- `incident-reports/01-ssh-brute-force.md` — INC-001: SSH Brute-Force Attack Against Linux Endpoint
- `incident-reports/02-unauthorized-user-creation.md` — INC-002: Unauthorized Local User Creation & Privilege Escalation

## Automation
- `scripts/alert_enricher.py` — Python script that parses `/var/ossec/logs/alerts/alerts.json`, filters high-severity alerts, enriches public source IPs via **AbuseIPDB**, and sends notifications to **Telegram**.

## Screenshots

### Custom SOC Monitoring Dashboard
<img src="soc-custom-dashboard.png" alt="Custom SOC Monitoring Dashboard" width="850" />

### SSH Brute-Force Detection (hydra / T1110.001)
<img src="ssh-bruteforce-alerts.png" alt="SSH Brute-Force Alerts" width="850" />

### Custom MITRE ATT&CK Rule Detections
<img src="custom-mitre-alerts.png" alt="Custom MITRE Alerts" width="850" />

### Active Monitored Endpoint
<img src="ubuntu-agent-active.png" alt="Active Ubuntu Agent" width="850" />

