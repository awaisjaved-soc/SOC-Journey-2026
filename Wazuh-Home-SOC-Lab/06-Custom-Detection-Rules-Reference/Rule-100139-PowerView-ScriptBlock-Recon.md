# Rule 100139 — PowerView ScriptBlock AD Enumeration (Event 4104)

- **Level:** 12
- **Status:** **TESTED** (Lab 18)
- **MITRE ATT&CK:** `T1087.002`, `T1059.001`

## Purpose
Detects PowerView-style AD enumeration cmdlets (`Get-NetUser`, `Get-NetComputer`, `Get-DomainTrust`, etc.) inside PowerShell ScriptBlock Logging (Event ID `4104`).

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
