# Incident Report 03: Windows Endpoint Telemetry — Encoded PowerShell & Registry Persistence

**Date:** 2026-12-15  
**Analyst:** Deepak Kiran  
**Severity:** High (Wazuh Level 12)  
**Affected Asset:** `windows-endpoint` (Windows 11 Pro ARM64, Sysmon `sysmon64a` + Wazuh Agent `4.14.11`)  
**MITRE ATT&CK Techniques:**
- `T1059.001` — Command and Scripting Interpreter: PowerShell
- `T1547.001` — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

---

## 1. Executive Summary
Sysmon (`Sysmon64a.exe` with the SwiftOnSecurity configuration) and the Wazuh Windows Agent were deployed on `windows-endpoint` to forward `Microsoft-Windows-Sysmon/Operational` eventchannel telemetry to `wazuh-server` (`192.168.64.6`). Two benign adversary simulations—Base64-encoded PowerShell execution and `HKCU\...\Run` registry persistence—were executed to validate endpoint visibility and alerting.

## 2. Timeline & Simulated Activity
| Time (UTC+4) | Action | MITRE Technique |
|---|---|---|
| 20:28 | Wazuh Agent (`WazuhSvc`) connected to `192.168.64.6:1514` and began forwarding Sysmon events | — |
| 20:28 | Executed Base64-encoded PowerShell command (`powershell.exe -EncodedCommand ...`) | `T1059.001` |
| 20:28 | Created and removed test Run key `SOCLabTest` under `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run` | `T1547.001` |
| 20:30 | Verified 611 endpoint events in Wazuh Threat Hunting, including High-severity Sysmon process alerts | — |

## 3. Observed Detections (Wazuh + Sysmon)
- **Rule `61618` (Level 12):** `Sysmon - Suspicious Process - svchost.exe`
- **Rule `92217` (Level 6):** `Executable dropped in Windows root folder`
- **Rule `92031` (Level 3):** `Discovery activity executed`
- **MITRE ATT&CK Dashboard:** Surfaced `PowerShell` (`T1059.001`), `Ingress Tool Transfer`, and `File Deletion` activity on `windows-endpoint`.

## 4. Investigation & Containment Steps (SOC Playbook)
1. **Inspect Process Tree:** Review Sysmon Event ID 1 (`ProcessCreate`) in Wazuh to confirm parent process (`ParentImage`), full `CommandLine`, and user context (`windows-endpoint`).
2. **Decode Obfuscated Payload:** Decode any Base64 `-EncodedCommand` arguments (UTF-16LE) to determine intent before escalating.
3. **Check Persistence:** Query `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and `HKLM\...\Run` for unauthorized autorun entries and remove malicious keys.
4. **Verify Cleanup:** Confirmed `SOCLabTest` registry property was removed immediately after validation.

## 5. Recommendations
- Restrict PowerShell execution via AppLocker / Constrained Language Mode where possible.
- Enable PowerShell Script Block Logging (Event ID 4104) alongside Sysmon Event ID 1 for full visibility into deobfuscated scripts.
- Alert on non-administrative users writing to `Run` / `RunOnce` registry keys.
