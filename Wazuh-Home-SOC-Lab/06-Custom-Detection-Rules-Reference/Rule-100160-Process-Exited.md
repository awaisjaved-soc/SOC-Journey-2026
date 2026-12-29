# Rule 100160 — Process Exited

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4689 lab](../08-Process-and-System-Events/Event-4689-process-exited/).*

| Field | Value |
|---|---|
| Rule ID | 100160 |
| Windows event | 4689 |
| Level | 3 |
| Status | Live observed |

## Deployed rule

The following is the rule element read from the live Wazuh 4.14.5 manager. It is shown separately for reference; retain the surrounding group when deploying.

```xml
<rule id="100160" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4689$</field>
    <description>Process exited: $(win.eventdata.processName); PID=$(win.eventdata.processId); account=$(win.eventdata.subjectUserName); exit status=$(win.eventdata.status)</description>
  </rule>
```

## Evidence and scope

Live observed: DC record 47003 and additional Wazuh screenshots. This is informational and potentially high-volume. Event 4689 does not contain process creation command line or token information.

![Wazuh alert evidence](../08-Process-and-System-Events/Event-4689-process-exited/images/Screenshot_25.png)

## Threat Hunting query

```text
rule.id: "100160"
```
