# Home SOC Lab: SIEM Monitoring, IDS & Detection Engineering

A multi-VM Security Operations Center (SOC) lab built on Apple Silicon (UTM) to simulate real-world attacks, engineer custom MITRE ATT&CK detections, monitor Linux & Windows endpoints, and automate alert enrichment.

## Architecture

```text
+-------------------------------------------------------------------+
|                   Apple Silicon Mac (UTM Host)                    |
|                                                                   |
|  +-------------------+        +--------------------------------+  |
|  |   kali (Attacker) |        |  ubuntu-endpoint (Victim/IDS)  |  |
|  |   192.168.64.5    |------->|  192.168.64.7                  |  |
|  |   nmap / hydra    |        |  Wazuh Agent + Suricata 8.0.8  |  |
|  +-------------------+        +---------------+----------------+  |
|                                               |                   |
|                                               v (Port 1514/1515)  |
|  +-------------------------+  +---------------+----------------+  |
|  | windows-endpoint        |  |   wazuh-server (SIEM/Manager)  |  |
|  | Windows 11 ARM64        |->|   192.168.64.6                 |  |
|  | Sysmon + Wazuh Agent    |  |   Wazuh 4.14.11 + OpenSearch   |  |
|  +-------------------------+  +---------------+----------------+  |
|                                               |                   |
|                                               v                   |
|                               +--------------------------------+  |
|                               |  Python Alert Enricher         |  |
|                               |  AbuseIPDB + Telegram Alerts   |  |
|                               +--------------------------------+  |
+-------------------------------------------------------------------+
```

## Lab Components

| VM / Tool | Role | Specs / Stack |
|---|---|---|
| `wazuh-server` (`192.168.64.6`) | SIEM, Manager, Indexer & Dashboard | Ubuntu 24.04.5 LTS ARM64, Wazuh 4.14.11 |
| `ubuntu-endpoint` (`192.168.64.7`) | Monitored Linux Endpoint + Network IDS | Ubuntu 24.04.5 LTS ARM64, Wazuh Agent, Suricata 8.0.8 (`eve.json`) |
| `windows-endpoint` | Monitored Windows Endpoint | Windows 11 Pro ARM64, Sysmon (`sysmon64a` + SwiftOnSecurity config), Wazuh Agent 4.14.11 |
| `kali` (`192.168.64.5`) | Adversary Simulation | Kali Linux ARM64 (`nmap`, `hydra`) |
| `scripts/alert_enricher.py` | SOAR / Alert Enrichment | Python 3 script parsing `alerts.json`, enriching external IPs via AbuseIPDB, and alerting via Telegram |

## MITRE ATT&CK Coverage & Custom Rules

| Rule ID | Severity | Source | MITRE ID | Technique |
|---|---|---|---|---|
| `100101` | Level 10 | Custom XML (`local_rules.xml`) | `T1136.001` | Create Account: Local Account |
| `100102` | Level 8 | Custom XML (`local_rules.xml`) | `T1548.003` | Abuse Elevation Control Mechanism: Sudo |
| `100103` | Level 10 | Custom XML + Suricata (`eve.json`) | `T1046` | Network Service Discovery (Recon/Scan) |
| Built-in | Level 10+ | Wazuh SSHD Rules | `T1110.001` | Brute Force: Password Guessing (`hydra`) |
| `61618` / `92217` | Level 12 / 6 | Sysmon (`Microsoft-Windows-Sysmon/Operational`) | `T1059.001` | Command & Scripting Interpreter: PowerShell |
| Sysmon / FIM | — | Sysmon + Wazuh FIM | `T1547.001` | Registry Run Keys / Startup Folder |

## Repository Structure

- `setup-guide/01-wazuh-install.md` — Wazuh 4.14.11 installation and storage troubleshooting notes
- `detection-rules/local_rules.xml` — Custom MITRE-mapped Wazuh detection rules (`100101`–`100103`)
- `incident-reports/01-ssh-brute-force.md` — Incident report for simulated Hydra SSH brute-force attack
- `incident-reports/02-unauthorized-user-creation.md` — Incident report for unauthorized local user creation & sudo escalation
- `incident-reports/03-windows-sysmon-powershell.md` — Incident report for Windows 11 Sysmon encoded PowerShell & Registry persistence
- `scripts/alert_enricher.py` — Automated alert parser, AbuseIPDB IP enricher, and Telegram notifier

## Screenshots

### Custom SOC Monitoring Dashboard
<img src="soc-custom-dashboard.png" alt="Home SOC Monitoring Dashboard" width="850" />

### Windows 11 + Sysmon Detections
<img src="windows-sysmon-alerts.png" alt="Windows Sysmon Alerts in Wazuh" width="850" />

### Custom MITRE ATT&CK Detection Rules
<img src="custom-mitre-alerts.png" alt="Custom MITRE Alerts" width="850" />

### SSH Brute-Force Alerts (`hydra`)
<img src="ssh-bruteforce-alerts.png" alt="SSH Brute-Force Alerts" width="850" />

### Active Linux Endpoint & Wazuh Overview
<img src="ubuntu-agent-active.png" alt="Active Ubuntu Endpoint" width="850" />
<img src="wazuh-dashboard.png" alt="Wazuh Overview Dashboard" width="850" />
