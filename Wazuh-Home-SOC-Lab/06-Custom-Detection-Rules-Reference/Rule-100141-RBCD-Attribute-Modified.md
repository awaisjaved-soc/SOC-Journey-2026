# Rule 100141 — RBCD Attribute Modified

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100141 |
| Event | 5136 |
| Level | 13 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/local_rules.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100141" level="13">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^5136$</field>
    <field name="win.eventdata.attributeLDAPDisplayName">^msDS-AllowedToActOnBehalfOfOtherIdentity$</field>
    <description>CRITICAL: RBCD Attribute (msDS-AllowedToActOnBehalfOfOtherIdentity) modified on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)</description>
    <mitre>
      <id>T1098</id>
      <id>T1558</id>
    </mitre>
    <group>rbcd,kerberos,</group>
  </rule>
```

## Evidence and scope

Deployed rule matches the delegation attribute. Review the actor, object and change before drawing a conclusion. Live alert evidence was not checked in this documentation pass.

```text
rule.id: "100141"
```
