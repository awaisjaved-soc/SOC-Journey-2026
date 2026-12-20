# Rule 100148 — Off-Hours Password Guessing

*Part of the [Custom Detection Rules reference](README.md). See the [Event 4625 lab guide](../05-Logon-and-Authentication-14-Events/Event-4625-logon-failure/).*

| Field | Value |
|---|---|
| Rule ID | 100148 |
| Event | 4625 |
| Level | 11 |
| Status | **Replay verified** |

## Rule

```xml
<group name="soclab,custom,windows,">
  <rule id="100148" level="11" frequency="4" timeframe="60">
    <if_matched_sid>100116</if_matched_sid>
    <field name="win.system.eventID">^4625$</field>
    <field name="win.eventdata.subStatus" type="pcre2">(?i)^0xc000006a$</field>
    <field name="win.eventdata.targetUserName" type="pcre2">^(?!-$)\S</field>
    <field name="win.eventdata.ipAddress" type="pcre2">^(?!-$)[0-9a-fA-F:.]+$</field>
    <same_field>win.eventdata.targetUserName</same_field>
    <same_field>win.eventdata.ipAddress</same_field>
    <same_field>win.eventdata.subStatus</same_field>
    <time>5 pm - 8 am</time>
    <description>Possible off-hours brute force: repeated bad-password logons for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.001</id></mitre>
    <group>authentication_failures,</group>
  </rule>
</group>
```

## Evidence and scope

Repeated off-hours bad-password failures. Replay confirmed the fourth failure from one account and IP. The Administrator sample was synthetic. No fresh live burst is claimed. The 5 PM–8 AM UTC window uses the manager clock and corresponds to 10 PM–1 PM PKT.

## Threat Hunting query

```text
rule.id: "100148"
```
