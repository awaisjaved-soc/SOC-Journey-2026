# Rule 100162 — PowerShell Module Activity

*Part of the [custom rules reference](README.md). See the [Event 4103 lab](../08-Process-and-System-Events/Event-4103-powershell-module-logging/).*

| Field | Value |
|---|---|
| Rule ID | 100162 |
| Windows event | 4103 |
| Level | 3 |
| Status | Live observed: record 2521 in the screenshot. |

This informational rule reports module activity from `Microsoft-Windows-PowerShell/Operational`. Review the payload, account and context; routine activity can be frequent.

![Wazuh alerts showing rule 100162, level and description](../08-Process-and-System-Events/Event-4103-powershell-module-logging/images/Screenshot_8.png)

```text
rule.id: "100162"
```

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/zz-100162-100163-module-logging.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100162" level="3">
    <if_sid>60009</if_sid>
    <field name="win.system.channel">^Microsoft-Windows-PowerShell/Operational$</field>
    <field name="win.system.eventID">^4103$</field>
    <description>PowerShell module activity on $(win.system.computer); record $(win.system.eventRecordID). Review event payload and context.</description>
  </rule>
```
