# Rule 100166 — Scheduled Task Disabled

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100166 |
| Event | 4701 |
| Level | 5 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/zz-100165-100166-task-state.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100166" level="5"><if_sid>60103</if_sid><field name="win.system.eventID">^4701$</field><description>Scheduled task disabled: $(win.eventdata.taskName); account=$(win.eventdata.subjectUserName); host=$(win.system.computer). Review whether change was expected.</description></rule>
```

## Evidence and scope

Live DC record 47595 reached this rule during a lab task test.

![Wazuh alert list showing rule 100166, level and description](../08-Process-and-System-Events/Event-4701-scheduled-task-disabled/images/Screenshot_9.png)

```text
rule.id: "100166"
```
