# Rule 100146 — Workstation Locked

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4800 lab guide](../05-Logon-and-Authentication-14-Events/Event-4800-workstation-locked/).*

| Field | Value |
|---|---|
| Rule ID | 100146 |
| Event | 4800 |
| Level | 3 |
| Status | **Live observed** |

## Rule

```xml
<group name="soclab,custom,windows,workstation_session,">
  <rule id="100146" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4800$</field>
    <description>Windows workstation locked by $(win.eventdata.targetUserName) on $(win.system.computer)</description>
  </rule>
</group>
```

## Evidence and scope

Workstation lock. Confirmed in indexed lab alerts after the level-0 visibility gap was closed.

## Threat Hunting query

```text
rule.id: "100146"
```
