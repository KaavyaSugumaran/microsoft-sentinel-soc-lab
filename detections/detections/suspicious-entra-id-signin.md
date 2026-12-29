# Detection: Suspicious Entra ID Sign-In (Impossible Travel / Risky Location)

**Data Source:** `SigninLogs`  
**MITRE ATT&CK:** T1078 (Valid Accounts)  
**Severity:** High  

## Objective
Identify successful Entra ID sign-ins from anomalous countries or multiple distinct countries for the same user within a short time window, indicating potential credential compromise or adversary-in-the-middle (AiTM) token theft.

## KQL Query
```kql
let timeframe = 4h;
SigninLogs
| where TimeGenerated >= ago(timeframe)
| where ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| where isnotempty(Country)
| summarize
    CountryCount = dcount(Country),
    Countries = make_set(Country),
    IPs = make_set(IPAddress),
    Apps = make_set(AppDisplayName),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by UserPrincipalName
| where CountryCount > 1
| sort by CountryCount desc

```
## SOC Triage & Investigation Steps
1. **Verify user travel or VPN usage:** Confirm whether the user is traveling or using a corporate/commercial VPN that routes traffic through another country.
2. **Check Conditional Access & MFA details:** Review `AuthenticationDetails` and `ConditionalAccessStatus` to see if MFA was satisfied, bypassed, or repeated rapidly (MFA fatigue).
3. **Inspect post-sign-in activity:** Query `AuditLogs` and `OfficeActivity` for inbox rule creation, MFA method registration, or unusual file downloads immediately after the sign-in.
4. **Contain if malicious:** Revoke active refresh tokens in Entra ID, reset the user's password, and remove any unauthorized MFA methods or inbox rules.
