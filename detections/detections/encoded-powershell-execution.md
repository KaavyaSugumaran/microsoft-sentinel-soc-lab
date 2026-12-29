# Detection: Encoded PowerShell Command Execution

**Data Source:** `DeviceProcessEvents` (Microsoft Defender for Endpoint / XDR)  
**MITRE ATT&CK:** T1059.001 (Command and Scripting Interpreter: PowerShell)  
**Severity:** High  

## Objective
Detect PowerShell processes launched with Base64-encoded command flags (`-enc`, `-EncodedCommand`, `-e`), a common technique used by attackers to obfuscate malicious payloads and evade basic string-based detections.

## KQL Query
```kql
let timeframe = 24h;
DeviceProcessEvents
| where Timestamp >= ago(timeframe)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", " -e ", "-ec ")
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    ProcessCommandLine
| sort by Timestamp desc
```

## SOC Triage & Investigation Steps
1. **Decode the Base64 payload:** Extract the encoded string from `ProcessCommandLine` and decode it safely (e.g., using CyberChef) to see what the script is actually executing.
2. **Check the parent process:** Review `InitiatingProcessFileName`—PowerShell spawned by `winword.exe`, `excel.exe`, or `wscript.exe` is a strong indicator of malicious activity compared to an IT admin tool.
3. **Inspect network and file activity:** Query `DeviceNetworkEvents` and `DeviceFileEvents` around the same `Timestamp` for the host to see if the script downloaded a secondary payload or contacted an external C2 IP.
4. **Contain if malicious:** Isolate the device in Microsoft Defender XDR, terminate the malicious process, and reset the compromised account's credentials.
