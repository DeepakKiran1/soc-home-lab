# Incident Report 02: Unauthorized Local User Creation & Privilege Escalation

- **Incident ID:** INC-002
- **Date / Time (UTC):** 2026-11-26 ~20:15 UTC
- **Severity:** High (Wazuh Rule Levels 8–10)
- **Target Asset:** `ubuntu-endpoint` (`192.168.64.7`)
- **MITRE ATT&CK:** `T1136.001` (Create Account: Local Account), `T1548.003` (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)
- **Status:** Contained & Resolved (Lab Simulation)

## Summary
Custom Wazuh detection rules triggered on `ubuntu-endpoint` after a privileged `sudo` command executed `useradd testuser`, indicating potential persistence via rogue local account creation.

## Detection & Evidence
- **Telemetry Source:** Linux `/var/log/auth.log` forwarded by the Wazuh agent.
- **Custom Rules Triggered:**
  - **Rule `100102` (Level 8):** `Custom: Sudo command executed on endpoint` (`T1548.003`)
  - **Rule `100101` (Level 10):** `Custom: New local user account created on Linux endpoint` (`T1136.001`)
- **Dashboard Impact:** `SOC - Top MITRE Techniques` recorded 18 `T1548.003` events and 6 `T1136.001` events across the test window.

## Triage & Root Cause
1. Reviewed the `sudo` command history to identify which user invoked `useradd`.
2. Confirmed `testuser` was created and subsequently deleted (`userdel testuser`) during detection validation.

## Containment & Remediation
- Remove any unauthorized accounts (`sudo userdel -r <account>`).
- Audit `/etc/sudoers` and `/etc/passwd` for unexpected privileged accounts or SSH keys.
- Alert on any `adduser`/`useradd` activity outside approved change windows.
