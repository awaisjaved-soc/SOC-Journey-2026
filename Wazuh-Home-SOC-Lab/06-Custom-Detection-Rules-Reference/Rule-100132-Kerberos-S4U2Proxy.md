# Rule 100132 — Kerberos S4U2Proxy Detection

*Part of the [custom rules reference](README.md).*

| Field | Value |
|---|---|
| Rule ID | 100132 |
| Event | 4769 |
| Level | 13 |

## Deployed rule

Read from the live manager: `/var/ossec/etc/rules/local_rules.xml`. The element is shown as deployed; keep its surrounding group when deploying.

```xml
<rule id="100132" level="13">
    <if_sid>100102,60144,60103</if_sid>
    <field name="win.system.eventID">^4769$</field>
    <field name="win.eventdata.targetUserName">^Administrator</field>
    <field name="win.eventdata.serviceName" type="pcre2">WIN-SOCLAB</field>
    <description>Kerberos S4U2Proxy: Impersonated Administrator TGS requested for WIN-SOCLAB (Lab 17)</description>
    <mitre><id>T1550.003</id><id>T1134.001</id></mitre>
    <group>kerberos_delegation,credential_access,</group>
  </rule>
```

## Evidence and scope

Deployed; known false-positive concern. The rule matches account and service names but does not check Transited Services. Its description alone does not establish S4U2Proxy or impersonation. Tuning remains pending an authentic positive and the saved RDP negative.

```text
rule.id: "100132"
```
