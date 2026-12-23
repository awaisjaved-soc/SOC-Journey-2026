# Rule 100156 — Domain Policy Changed

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4739 lab](../07-Audit-and-Policy-Change-Events/Event-4739-domain-policy-changed/).*

| Field | Value |
|---|---|
| Rule ID | 100156 |
| Event | 4739 |
| Level | 8 |
| Status | Live observed: records 46501 and 46502. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100156" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4739$</field>
    <description>Domain policy changed on $(win.system.computer) by $(win.eventdata.subjectUserName); review changed attributes in event details</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: records 46501 and 46502. The test changed the account lockout threshold from 5 to 6 and back to 5. Inspect populated changed attributes and the actor. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100156"
```
