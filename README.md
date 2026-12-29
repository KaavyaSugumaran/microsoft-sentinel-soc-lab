# microsoft-sentinel-soc-lab
Hands-on Microsoft Sentinel &amp; Defender XDR SOC lab featuring KQL detection rules, threat hunting queries, and incident triage write-ups (SC-200).
# Microsoft Sentinel & Defender XDR — SOC Detection Lab

**Author:** Kaavya Sugumaran 
**Certification:** Microsoft Certified: Security Operations Analyst Associate (SC-200, May 2026)  
**Focus:** KQL Detection Engineering, Incident Triage, Microsoft Sentinel & Entra ID  

## Overview
This repository documents hands-on Microsoft Sentinel and Defender XDR detection rules, KQL threat-hunting queries, and incident investigation write-ups mapped to the MITRE ATT&CK framework.

## Repository Structure
- `/detections` — Custom KQL analytics rules and hunting queries
- `/investigations` — Simulated SOC incident triage and response notes
- `/screenshots` — Sanitized portal evidence and query outputs

## Detections
| Detection | Data Source | MITRE ATT&CK | Status |
|---|---|---|---|
| [Brute-Force Logon Detection](detections/brute-force-logon-detection.md) | SecurityEvent | T1110 | Completed |
| [Suspicious Entra ID Sign-In](detections/suspicious-entra-id-signin.md) | SigninLogs | T1078 | Completed |
| [Encoded PowerShell Execution](detections/encoded-powershell-execution.md) | DeviceProcessEvents | T1059.001 | Completed |
