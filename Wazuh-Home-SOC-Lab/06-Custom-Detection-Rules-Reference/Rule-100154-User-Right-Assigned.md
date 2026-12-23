# Rule 100154 — User Right Assigned

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4704 lab](../07-Audit-and-Policy-Change-Events/Event-4704-user-right-assigned/).*

| Field | Value |
|---|---|
| Rule ID | 100154 |
| Event | 4704 |
| Level | 8 |
| Status | Live observed: record 46463. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100154" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4704$</field>
    <field name="win.eventdata.privilegeList" type="pcre2">\S</field>
    <description>User right assigned on $(win.system.computer): $(win.eventdata.privilegeList) to $(win.eventdata.targetSid) by $(win.eventdata.subjectUserName)</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: record 46463. SeTimeZonePrivilege was temporarily granted to alexrivera and then removed. Privileges differ from logon rights. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100154"
```
