# Rule 100165 — Scheduled Task Enabled

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100165 |
| Event | 4700 |
| Level | 5 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/zz-100165-100166-task-state.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100165" level="5"><if_sid>60103</if_sid><field name="win.system.eventID">^4700$</field><description>Scheduled task enabled: $(win.eventdata.taskName); account=$(win.eventdata.subjectUserName); host=$(win.system.computer). Review whether change was expected.</description></rule>
```

## Evidence and scope

Live DC record 47596 reached this rule during a lab task test.

![Wazuh alert list showing rule 100165, level and description](../08-Process-and-System-Events/Event-4700-scheduled-task-enabled/images/Screenshot_3.png)

```text
rule.id: "100165"
```
