# Detection: Brute-Force Logon Attempts (Windows)

**Data Source:** `SecurityEvent`  
**MITRE ATT&CK:** T1110 (Brute Force)  
**Severity:** Medium  

## Objective
Detect a high volume of failed Windows logon attempts (Event ID `4625`) from a single source IP address within a short time window, indicating a potential brute-force or password-spraying attempt.

## KQL Query
```kql
let timeframe = 10m;
let threshold = 10;
SecurityEvent
| where TimeGenerated >= ago(timeframe)
| where EventID == 4625
| summarize
    FailedAttempts = count(),
    TargetAccounts = make_set(TargetAccount),
    FirstAttempt = min(TimeGenerated),
    LastAttempt = max(TimeGenerated)
    by IpAddress, Computer
| where FailedAttempts >= threshold
| sort by FailedAttempts desc

```
## SOC Triage & Investigation Steps
1. **Check for a subsequent success:** Query Event ID `4624` for the same `IpAddress` and `TargetAccount` to see if the attacker eventually logged in.
2. **Enrich the source IP:** Check IP reputation (e.g., VirusTotal, AbuseIPDB) and verify whether it belongs to a known corporate VPN, scanner, or external threat actor.
3. **Identify the attack pattern:** Review `TargetAccounts`—many failures against one account suggests brute force; failures across many accounts suggests password spraying.
4. **Contain if malicious:** Block the source IP at the firewall/NSG, reset affected credentials, and revoke active Entra ID sessions if compromise is confirmed.
