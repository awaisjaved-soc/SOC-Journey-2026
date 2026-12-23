# Rule 100151 — Logon Right Granted

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4717 lab](../07-Audit-and-Policy-Change-Events/Event-4717-logon-right-granted/).*

| Field | Value |
|---|---|
| Rule ID | 100151 |
| Event | 4717 |
| Level | 8 |
| Status | Live observed: record 46461. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100151" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4717$</field>
    <field name="win.eventdata.accessGranted" type="pcre2">\S</field>
    <description>Logon right granted on $(win.system.computer): $(win.eventdata.accessGranted) to $(win.eventdata.targetSid) by $(win.eventdata.subjectUserName)</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: record 46461. SeInteractiveLogonRight was granted to alexrivera for a controlled test; review target SID and access right. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100151"
```
