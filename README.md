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

## Detections (In Progress)
| Detection | Data Source | MITRE ATT&CK | Status |
|---|---|---|---|
| Brute-Force Logon Detection | SecurityEvent | T1110 | Upcoming |
| Suspicious Entra ID Sign-In | SigninLogs | T1078 | Upcoming |
| Encoded PowerShell Execution | DeviceProcessEvents / SecurityEvent | T1059.001 | Upcoming |
