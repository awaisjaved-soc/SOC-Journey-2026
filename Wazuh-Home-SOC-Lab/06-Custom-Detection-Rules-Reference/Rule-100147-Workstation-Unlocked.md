# Rule 100147 — Workstation Unlocked

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4801 lab guide](../05-Logon-and-Authentication-14-Events/Event-4801-workstation-unlocked/).*

| Field | Value |
|---|---|
| Rule ID | 100147 |
| Event | 4801 |
| Level | 3 |
| Status | **Live observed** |

## Rule

```xml
<group name="soclab,custom,windows,workstation_session,">
  <rule id="100147" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4801$</field>
    <description>Windows workstation unlocked by $(win.eventdata.targetUserName) on $(win.system.computer)</description>
  </rule>
</group>
```

## Evidence and scope

Workstation unlock. Confirmed in indexed lab alerts after the level-0 visibility gap was closed.

## Threat Hunting query

```text
rule.id: "100147"
```
