# Rule 100152 — Logon Right Removed

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4718 lab](../07-Audit-and-Policy-Change-Events/Event-4718-logon-right-removed/).*

| Field | Value |
|---|---|
| Rule ID | 100152 |
| Event | 4718 |
| Level | 8 |
| Status | Live observed: record 46462. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100152" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4718$</field>
    <field name="win.eventdata.accessRemoved" type="pcre2">\S</field>
    <description>Logon right removed on $(win.system.computer): $(win.eventdata.accessRemoved) from $(win.eventdata.targetSid) by $(win.eventdata.subjectUserName)</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: record 46462. SeInteractiveLogonRight was removed after the test; review the account, right and surrounding policy changes. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100152"
```
