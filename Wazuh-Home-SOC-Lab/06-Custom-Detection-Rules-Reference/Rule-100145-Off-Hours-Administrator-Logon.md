# Rule 100145 — Off-Hours Administrator Logon

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4624 lab guide](../05-Logon-and-Authentication-14-Events/Event-4624-logon-success/).*

| Field | Value |
|---|---|
| Rule ID | 100145 |
| Event | 4624 |
| Level | 12 |
| Status | **Live observed** |

## Rule

```xml
<group name="soclab,custom,">
  <rule id="100145" level="12">
    <if_sid>100113</if_sid>
    <time>5 pm - 8 am</time>
    <description>Off-hours Administrator logon: $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress) (logon type $(win.eventdata.logonType))</description>
    <group>authentication_success,</group>
  </rule>
</group>
```

## Evidence and scope

Off-hours built-in Administrator success. Confirmed in indexed lab alerts. The 5 PM–8 AM UTC window uses the manager clock and corresponds to 10 PM–1 PM PKT.

## Threat Hunting query

```text
rule.id: "100145"
```
