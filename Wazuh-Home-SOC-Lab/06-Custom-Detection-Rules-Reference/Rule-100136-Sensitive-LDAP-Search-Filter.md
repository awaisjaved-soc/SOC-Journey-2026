# Rule 100136 — Sensitive LDAP Search Filter (Event 1644)

- **Level:** 12
- **Status:** **TESTED** (Lab 18)
- **MITRE ATT&CK:** `T1087.002`, `T1069.002`

## Purpose
Detects sensitive LDAP reconnaissance queries (SPN harvesting, Constrained/Unconstrained Delegation discovery) logged by Directory Service Event ID `1644` on the Domain Controller.

## XML Definition
```xml
<rule id="100136" level="12">
  <if_group>windows</if_group>
  <field name="win.system.eventID">^1644$</field>
  <match type="pcre2">(?i)(msDS-AllowedToDelegateTo|1\.2\.840\.113556\.1\.4\.803|servicePrincipalName=\*)</match>
  <description>LDAP search with enumeration-signature filter (possible BloodHound/PowerView AD recon)</description>
  <mitre>
    <id>T1087.002</id>
    <id>T1069.002</id>
  </mitre>
  <group>ad_enumeration,recon,</group>
</rule>
```
