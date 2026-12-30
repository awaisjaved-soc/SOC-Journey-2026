# Rule 100162 — PowerShell Module Activity

*Part of the [custom rules reference](README.md). See the [Event 4103 lab](../08-Process-and-System-Events/Event-4103-powershell-module-logging/).*

| Field | Value |
|---|---|
| Rule ID | 100162 |
| Windows event | 4103 |
| Level | 3 |
| Status | Live observed: record 2521 in the screenshot. |

This informational rule reports module activity from `Microsoft-Windows-PowerShell/Operational`. Review the payload, account and context; routine activity can be frequent. The exact deployed XML was not available for verification during this documentation update and is intentionally not reconstructed here.

![Live Wazuh alert](../08-Process-and-System-Events/Event-4103-powershell-module-logging/images/Screenshot_11.png)

```text
rule.id: "100162"
```
