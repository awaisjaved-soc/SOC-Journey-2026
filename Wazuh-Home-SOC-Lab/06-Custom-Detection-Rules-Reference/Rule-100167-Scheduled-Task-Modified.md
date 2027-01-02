# Rule 100167 — Scheduled Task Modified

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100167 |
| Event | 4702 |
| Level | 5 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/zz-100167-task-modified.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100167" level="5">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4702$</field>
    <description>Scheduled task modified: $(win.eventdata.taskName); account=$(win.eventdata.subjectUserName); host=$(win.system.computer). Review whether change was expected.</description>
  </rule>
```

## Evidence and scope

Live DC record 47622 reached this rule during a lab task test.

![Wazuh alert list showing rule 100167, level and description](../08-Process-and-System-Events/Event-4702-scheduled-task-modified/images/Screenshot_14.png)

```text
rule.id: "100167"
```
