# Rule 100150 — Kerberos Policy Changed

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4713 lab](../07-Audit-and-Policy-Change-Events/Event-4713-kerberos-policy-changed/).*

| Field | Value |
|---|---|
| Rule ID | 100150 |
| Event | 4713 |
| Level | 8 |
| Status | Live observed: records 46465 and 46466. |

## Rule

```xml
<group name="soclab,custom,windows,policy_change_detail,">
  <rule id="100150" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4713$</field>
    <field name="win.eventdata.kerberosPolicyChange" type="pcre2">^(?!\s*--?\s*$).*\S</field>
    <description>Kerberos policy changed on $(win.system.computer) by $(win.eventdata.subjectUserName): $(win.eventdata.kerberosPolicyChange) [new value (old value)]</description>
  </rule>
</group>
```

## Evidence and scope

Live observed: records 46465 and 46466. KerMaxT and KerProxy values are 100-nanosecond intervals, reported as new value (old value). Verify effective policy and planned changes. The XML above is the live manager definition captured for this lab.

## Threat Hunting query

```text
rule.id: "100150"
```
