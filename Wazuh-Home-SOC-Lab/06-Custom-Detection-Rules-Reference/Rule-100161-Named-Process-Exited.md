# Rule 100161 — Named Process Exited

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100161 |
| Event | 4689 |
| Level | 10 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/zz-100161-named-tool-exit.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100161" level="10">
    <if_sid>100160</if_sid>
    <field name="win.eventdata.processName" type="pcre2">(?i)(mimikatz|rubeus|sharphound)[.]exe$</field>
    <description>Named tool process exited: $(win.eventdata.processName); PID=$(win.eventdata.processId); account=$(win.eventdata.subjectUserName); exit status=$(win.eventdata.status)</description>
  </rule>
```

## Evidence and scope

Synthetic replay passed. A fresh live matching alert remains unverified. This rule identifies selected names on exit; it does not calculate process duration.

```text
rule.id: "100161"
```
