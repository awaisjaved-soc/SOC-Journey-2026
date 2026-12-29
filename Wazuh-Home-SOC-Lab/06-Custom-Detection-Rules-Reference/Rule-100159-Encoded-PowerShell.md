# Rule 100159 — Encoded PowerShell

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4688 lab](../08-Process-and-System-Events/Event-4688-process-created/).*

| Field | Value |
|---|---|
| Rule ID | 100159 |
| Windows event | 4688 |
| Level | 8 |
| Status | Live observed |

## Deployed rule

The following is the rule element read from the live Wazuh 4.14.5 manager. It is shown separately for reference; retain the surrounding group when deploying.

```xml
<rule id="100159" level="8"><if_sid>67027</if_sid><field name="win.eventdata.newProcessName" type="pcre2">(?i)(powershell|pwsh)[.]exe$</field><field name="win.eventdata.commandLine" type="pcre2">(?i)-(encodedcommand|enc|e)[[:space:]]</field><description>Encoded PowerShell $(win.eventdata.commandLine); creator=$(win.eventdata.subjectUserName); target=$(win.eventdata.targetUserName); token=$(win.eventdata.tokenElevationType); integrity=$(win.eventdata.mandatoryLabel)</description></rule>
```

## Evidence and scope

Live observed: harmless encoded PowerShell, DC record 46907. Encoding alone is not malicious; investigate user, host, parent and command context.

![Wazuh alert evidence](../08-Process-and-System-Events/Event-4688-process-created/images/Screenshot_16.png)

## Threat Hunting query

```text
rule.id: "100159"
```
