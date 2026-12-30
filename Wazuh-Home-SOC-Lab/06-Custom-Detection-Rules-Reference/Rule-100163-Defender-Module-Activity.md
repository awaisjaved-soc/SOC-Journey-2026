# Rule 100163 — Defender-related Module Activity

*Part of the [custom rules reference](README.md). See the [Event 4103 lab](../08-Process-and-System-Events/Event-4103-powershell-module-logging/).*

| Field | Value |
|---|---|
| Rule ID | 100163 |
| Windows event | 4103 |
| Level | 9 |
| Status | Synthetic replay tested; no live alert verified. |

The documented detection is a child of 100162, looking for a module payload referencing `Set-MpPreference` and `DisableRealtimeMonitoring`. A match is context for investigation; it does not establish that a protection setting changed.

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/zz-100162-100163-module-logging.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100163" level="9">
    <if_sid>100162</if_sid>
    <field name="win.eventdata.payload" type="pcre2">(?is)CommandInvocation[(]Set-MpPreference[)].*DisableRealtimeMonitoring</field>
    <description>PowerShell module activity references Defender real-time monitoring configuration on $(win.system.computer); review account, parameter value and context.</description>
  </rule>
```
