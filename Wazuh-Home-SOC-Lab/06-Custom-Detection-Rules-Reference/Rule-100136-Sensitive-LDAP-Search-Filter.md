# Rule 100136 — Sensitive LDAP Search Filter (Event 1644)

- **Level:** 12
- **Status:** **TESTED** (Lab 18)
- **MITRE ATT&CK:** `T1087.002`, `T1069.002`

## Purpose
Detects sensitive LDAP reconnaissance queries (SPN harvesting, Constrained/Unconstrained Delegation discovery) logged by Directory Service Event ID `1644` on the Domain Controller (`WIN-SOCLAB`).

## Troubleshooting & Fixes Applied in Lab 18
1. **Event 1644 not logging:** `16 LDAP Interface Events` alone was not enough — we enabled `15 Field Engineering = 5` and lowered `Expensive Search Results Threshold` & `Inefficient Search Results Threshold` to `1`.
2. **Missing log channel:** Added `<location>Directory Service</location>` (`eventchannel`) to `C:\Program Files (x86)\ossec-agent\ossec.conf` on the DC.
3. **Parent SID mismatch:** Changed `<if_sid>60103</if_sid>` to `<if_group>windows</if_group>` because `Directory Service` events are not under Security rule `60103`.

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

## Live Test Evidence (Wazuh SIEM)
![Wazuh 100136 alerts](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/18-AD-Enumeration-and-LDAP-Recon/screenshots/Screenshot_19.png)
![Wazuh 100136 document details](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/18-AD-Enumeration-and-LDAP-Recon/screenshots/Screenshot_20.png)
