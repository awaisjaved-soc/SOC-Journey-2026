# Rule 100139 — PowerView ScriptBlock AD Enumeration (Event 4104)

- **Level:** 12
- **Status:** **TESTED** (Lab 18)
- **MITRE ATT&CK:** `T1087.002`, `T1059.001`

## Purpose
Detects PowerView-style AD enumeration cmdlets (`Get-NetUser`, `Get-NetComputer`, `Get-DomainTrust`, etc.) inside PowerShell ScriptBlock Logging (Event ID `4104`).

## Troubleshooting & Fixes Applied in Lab 18
1. **Event 4104 not logging:** Enabled `EnableScriptBlockLogging = 1` under `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` and launched a **new** PowerShell process so the policy took effect.
2. **Missing log channel:** Added `<location>Microsoft-Windows-PowerShell/Operational</location>` (`eventchannel`) to `C:\Program Files (x86)\ossec-agent\ossec.conf`.
3. **Parent SID mismatch:** Changed `<if_sid>60103</if_sid>` to `<if_group>windows</if_group>`.

## XML Definition
```xml
<rule id="100139" level="12">
  <if_group>windows</if_group>
  <field name="win.system.eventID">^4104$</field>
  <match type="pcre2">(?i)(Get-NetUser|Get-NetGroup|Get-NetComputer|Get-DomainTrust|Get-DomainObject|Get-NetSession|Invoke-ShareFinder|Find-LocalAdminAccess|Get-DomainUser|Get-DomainComputer|Get-DomainGroup)</match>
  <description>PowerView-style AD enumeration cmdlets in PowerShell script block (possible AD recon)</description>
  <mitre>
    <id>T1087.002</id>
    <id>T1059.001</id>
  </mitre>
  <group>ad_enumeration,recon,</group>
</rule>
```

## Live Test Evidence (Wazuh SIEM)
![Wazuh 100139 alerts](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/18-AD-Enumeration-and-LDAP-Recon/screenshots/Screenshot_31.png)
![Wazuh 100139 document details](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/18-AD-Enumeration-and-LDAP-Recon/screenshots/Screenshot_34.png)
