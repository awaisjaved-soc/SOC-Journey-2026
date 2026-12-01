# Rule 100138 — BloodHound / SharpHound / AdFind Artifact Created (Sysmon Event 11)

- **Level:** 13
- **Status:** UNTESTED (Lab 18)
- **MITRE ATT&CK:** `T1087.002`, `T1059.001`

## Purpose
Detects creation of BloodHound, SharpHound, or AdFind output/binary files on disk via Sysmon Event ID `11`.

## XML Definition
```xml
<rule id="100138" level="13">
  <if_sid>61613</if_sid>
  <field name="win.system.eventID">^11$</field>
  <field name="win.eventdata.targetFilename" type="pcre2">(?i)(BloodHound\.zip|_BloodHound|SharpHound\.exe|SharpHound\.ps1|AdFind\.exe)</field>
  <description>BloodHound/SharpHound/AdFind artifact created on disk (possible AD recon tooling)</description>
  <mitre>
    <id>T1087.002</id>
    <id>T1059.001</id>
  </mitre>
  <group>ad_enumeration,recon,</group>
</rule>
```
