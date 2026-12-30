# Rule 100164 — Scheduled Task Deleted

*Part of the [custom rules reference](README.md). See the [Event 4699 lab](../08-Process-and-System-Events/Event-4699-scheduled-task-deleted/).*

| Field | Value |
|---|---|
| Rule ID | 100164 |
| Windows event | Security 4699 |
| Level | 5 |
| Parent | 60103 |
| Status | Live observed: DC event record 47557. |

The deployed rule identifies scheduled task deletion and includes task name, account and host in the description. It indicates an activity to review, not proof that a deletion is malicious. A live alert is shown below.

![Wazuh alert list showing rule 100164, level and description](../08-Process-and-System-Events/Event-4699-scheduled-task-deleted/images/Screenshot_8.png)

```text
rule.id: "100164"
```

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/zz-100164-task-deleted.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100164" level="5">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4699$</field>
    <description>Scheduled task deleted: $(win.eventdata.taskName); account=$(win.eventdata.subjectUserName); host=$(win.system.computer). Review whether deletion was expected.</description>
  </rule>
```
