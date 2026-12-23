# Rule 100155 — User Right Removed

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4705 lab](../07-Audit-and-Policy-Change-Events/Event-4705-user-right-removed/).*

| Field | Value |
|---|---|
| Rule ID | 100155 |
| Event | 4705 |
| Level | 8 |
| Status | Live observed: record 46464. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100155" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4705$</field>
    <field name="win.eventdata.privilegeList" type="pcre2">\S</field>
    <description>User right removed on $(win.system.computer): $(win.eventdata.privilegeList) from $(win.eventdata.targetSid) by $(win.eventdata.subjectUserName)</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: record 46464. Removal of SeTimeZonePrivilege from alexrivera restored the test state. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100155"
```
