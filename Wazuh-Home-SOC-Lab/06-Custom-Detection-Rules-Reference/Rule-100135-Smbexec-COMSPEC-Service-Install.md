# Rule 100135 — Critical: `smbexec` COMSPEC Service Install

*Part of [Custom Detection Rules — Master Reference](README.md). Status: **TESTED & VERIFIED** (Lab 17).*

| Field | Value |
|---|---|
| **Rule ID** | `100135` |
| **Level** | `13` (Maximum Critical High-Severity Alert) |
| **Event Source** | Windows System Event ID `7045` (Service Installed) |
| **MITRE ATT&CK** | **T1543.003**, **T1021.002** |
| **Parent Rule** | `100104` (`<if_sid>100104</if_sid>`) |

## Rule Definition (XML)

```xml
<rule id="100135" level="13">
  <if_sid>100104</if_sid>
  <field name="win.eventdata.imagePath" type="pcre2">(?i)%COMSPEC%.*/Q /c.*\\%COMPUTERNAME%\\C\$</field>
  <description>smbexec-style service install: COMSPEC bat-drop with C$ output redirect (possible lateral movement tooling)</description>
  <mitre>
    <id>T1543.003</id>
    <id>T1021.002</id>
  </mitre>
  <group>lateral_movement,persistence,</group>
</rule>
```

## Find It in Wazuh (DQL)

```text
rule.id: 100135
```
