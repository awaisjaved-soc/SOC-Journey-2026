# Rule 100153 — Audit Setting Removed

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4719 lab](../07-Audit-and-Policy-Change-Events/Event-4719-audit-policy-changed/).*

| Field | Value |
|---|---|
| Rule ID | 100153 |
| Event | 4719 |
| Level | 8 |
| Status | Live observed: removal record 46478. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100153" level="8">
    <if_sid>60112</if_sid>
    <field name="win.system.eventID">^4719$</field>
    <field name="win.eventdata.auditPolicyChanges" type="pcre2">(?i)(?:^|,)\s*(?:Success|Failure)\s+removed\s*(?=,|$)</field>
    <field name="win.eventdata.auditPolicyChanges" type="pcre2" negate="yes">(?i)(?:^|,)\s*(?:Success|Failure)\s+added\s*(?=,|$)</field>
    <description>Windows audit setting reduced on $(win.system.computer): $(win.eventdata.subcategory) [$(win.eventdata.subcategoryGuid)] - $(win.eventdata.auditPolicyChanges) by $(win.eventdata.subjectUserName)</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: removal record 46478. Additions and removal-only changes have separate alerts. Group Policy can apply several subcategory changes together; inspect each change. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100153"
```
