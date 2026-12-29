# Rule 100158 — Named Process Start

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4688 lab](../08-Process-and-System-Events/Event-4688-process-created/).*

| Field | Value |
|---|---|
| Rule ID | 100158 |
| Windows event | 4688 |
| Level | 10 |
| Status | Live observed |

## Deployed rule

The following is the rule element read from the live Wazuh 4.14.5 manager. It is shown separately for reference; retain the surrounding group when deploying.

```xml
<rule id="100158" level="10"><if_sid>67027</if_sid><field name="win.eventdata.newProcessName" type="pcre2">(?i)(mimikatz|rubeus|sharphound)[.]exe$</field><description>Named tool $(win.eventdata.newProcessName); creator=$(win.eventdata.subjectUserName); target=$(win.eventdata.targetUserName); token=$(win.eventdata.tokenElevationType); integrity=$(win.eventdata.mandatoryLabel)</description></rule>
```

## Evidence and scope

Live observed: three alerts from user-performed benign renamed-binary tests; screenshot shows the three matching paths. This is a name match, not proof the actual security tools or their behavior ran. The unanchored filename prefix can produce lookalike matches; renamed tools can be missed.

![Wazuh alert evidence](../08-Process-and-System-Events/Event-4688-process-created/images/Screenshot_23.png)

## Threat Hunting query

```text
rule.id: "100158"
```
