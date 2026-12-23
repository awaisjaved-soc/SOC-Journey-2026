# Rule 100149 — Audit Setting Enabled

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4719 lab](../07-Audit-and-Policy-Change-Events/Event-4719-audit-policy-changed/).*

| Field | Value |
|---|---|
| Rule ID | 100149 |
| Event | 4719 |
| Level | 8 |
| Status | Live observed: additions, including Authentication Policy Change record 46490. |

## Rule

```xml
<group name="soclab,custom,windows,audit_policy_change,">
  <rule id="100149" level="8">
    <if_sid>60112</if_sid>
    <field name="win.system.eventID">^4719$</field>
    <field name="win.eventdata.auditPolicyChanges" type="pcre2">(?i)(?:^|,)\s*(?:Success|Failure)\s+added\s*(?=,|$)</field>
    <description>Windows audit setting enabled on $(win.system.computer): $(win.eventdata.auditPolicyChanges) - $(win.eventdata.subcategory) [$(win.eventdata.subcategoryGuid)] by $(win.eventdata.subjectUserName)</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: additions, including Authentication Policy Change record 46490. Additions and removal-only changes have separate alerts. Group Policy can apply several subcategory changes together; inspect each change. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100149"
```
