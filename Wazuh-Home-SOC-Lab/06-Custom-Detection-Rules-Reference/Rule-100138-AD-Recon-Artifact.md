# Rule 100138 — AD Reconnaissance Artifact

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100138 |
| Event | Sysmon 11 |
| Level | 13 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/local_rules.xml`. The element is shown as deployed; keep its surrounding group when deploying.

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

## Evidence and scope

Deployed rule matches selected filenames; a match alone does not establish intent. Live alert evidence was not checked in this documentation pass.

```text
rule.id: "100138"
```
