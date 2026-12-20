# Rule 100143 — Explicit Credentials Logon

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4648 lab guide](../05-Logon-and-Authentication-14-Events/Event-4648-explicit-credentials/).*

| Field | Value |
|---|---|
| Rule ID | 100143 |
| Event | 4648 |
| Level | 3 |
| Status | **Live observed** |

## Rule

```xml
<group name="windows,windows_security,">
  <rule id="100143" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4648$</field>
    <description>Windows logon attempted using explicit credentials</description>
  </rule>
</group>
```

## Evidence and scope

Explicit credential use. Confirmed in indexed lab alerts.

## Threat Hunting query

```text
rule.id: "100143"
```
