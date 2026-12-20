# Rule 100144 — NTLM Credential Validation Success

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4776 lab guide](../05-Logon-and-Authentication-14-Events/Event-4776-credential-validation/).*

| Field | Value |
|---|---|
| Rule ID | 100144 |
| Event | 4776 |
| Level | 3 |
| Status | **Live observed** |

## Rule

```xml
<group name="windows,windows_security,">
  <rule id="100144" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4776$</field>
    <field name="win.eventdata.status">^0x0$</field>
    <description>Windows NTLM credential validation succeeded</description>
  </rule>
</group>
```

## Evidence and scope

Successful NTLM validation. Confirmed in indexed lab alerts.

## Threat Hunting query

```text
rule.id: "100144"
```
