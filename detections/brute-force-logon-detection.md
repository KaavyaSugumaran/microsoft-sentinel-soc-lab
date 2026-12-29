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
