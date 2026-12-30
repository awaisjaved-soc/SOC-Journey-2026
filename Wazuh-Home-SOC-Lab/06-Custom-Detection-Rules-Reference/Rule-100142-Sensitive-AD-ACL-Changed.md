# Rule 100142 — Sensitive AD ACL Changed

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100142 |
| Event | 5136 |
| Level | 12 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/local_rules.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100142" level="12">
    <if_sid>60229</if_sid>
    <field name="win.system.eventID">^5136$</field>
    <field name="win.eventdata.attributeLDAPDisplayName">^nTSecurityDescriptor$</field>
    <field name="win.eventdata.objectDN" type="pcre2">(?i)(Domain Admins|Enterprise Admins|AdminSDHolder|krbtgt|Tier0-Test-Group|^DC=)</field>
    <description>AD ACL Abuse: Sensitive nTSecurityDescriptor modified on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName).</description>
    <mitre>
      <id>T1222.001</id>
      <id>T1098</id>
    </mitre>
  </rule>
```

## Evidence and scope

Deployed rule matches security descriptor changes on selected objects. Determine what changed and whether it was authorized.

```text
rule.id: "100142"
```
