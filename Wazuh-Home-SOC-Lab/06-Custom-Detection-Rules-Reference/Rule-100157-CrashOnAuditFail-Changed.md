# Rule 100157 — CrashOnAuditFail Changed

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4906 lab](../07-Audit-and-Policy-Change-Events/Event-4906-crash-on-audit-fail-changed/).*

| Field | Value |
|---|---|
| Rule ID | 100157 |
| Event | 4906 |
| Level | 8 |
| Status | Live observed in screenshot: record 46513. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100157" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4906$</field>
    <description>CrashOnAuditFail setting changed on $(win.system.computer); review the event details</description>
  </rule>
</group>
```

## Evidence and scope

Live observed in screenshot: record 46513. The screenshots show a change to CrashOnAuditFail and its later restoration; do not enable the setting casually because an audit failure can halt the system. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100157"
```
