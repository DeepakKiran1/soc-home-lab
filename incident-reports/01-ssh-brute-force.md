# Incident Report 01: SSH Brute-Force Attack Against Linux Endpoint

- **Incident ID:** INC-001
- **Date / Time (UTC):** 2026-11-26 ~17:50 UTC
- **Severity:** High (Wazuh Rule Levels 5–10)
- **Target Asset:** `ubuntu-endpoint` (`192.168.64.7`)
- **Source IP:** `192.168.64.5` (Kali Linux)
- **MITRE ATT&CK:** `T1110` / `T1110.001` (Brute Force: Password Guessing)
- **Status:** Contained & Resolved (Lab Simulation)

## Summary
Wazuh detected a rapid sequence of failed SSH authentication attempts targeting user `deepak` on `ubuntu-endpoint` (`192.168.64.7`) originating from `192.168.64.5`.

## Detection & Evidence
- **Telemetry Source:** `/var/log/auth.log` collected by the Wazuh agent on `ubuntu-endpoint`.
- **Alerts Triggered:**
  - `sshd: authentication failed.`
  - `syslog: User missed the password more than one time`
  - `sshd: brute force trying to get access to the system. Authentication failed.`
- **Dashboard Impact:** `SOC - Top Source IPs` flagged `192.168.64.5` as the highest-volume attacker IP; `SOC - Top MITRE Techniques` recorded 17 `T1110.001` hits.

## Triage & Root Cause
1. Verified the source IP (`192.168.64.5`) was not an authorized management host.
2. Confirmed all attempts failed (0 successful logins from `192.168.64.5` in the same window).
3. Correlated with earlier `nmap` reconnaissance (`T1046`) from the same IP.

## Containment & Remediation
- Block `192.168.64.5` at the host firewall (`sudo ufw deny from 192.168.64.5`).
- Disable SSH password authentication (`PasswordAuthentication no` in `/etc/ssh/sshd_config`) and enforce SSH key-based login.
- Enable `fail2ban` or Wazuh Active Response to automatically block repeated failed logins.
