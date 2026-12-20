# Phase 2 authentication rules

Exact rule definitions from the Wazuh 4.14.5 manager. The off-hours windows use the manager clock. 5 PM–8 AM UTC corresponds to 10 PM–1 PM PKT.

[Importable XML files](phase-2-xml/) preserve the manager filenames. Review the loaded IDs first. These files document rules already deployed in this lab.

## Rule 100143

**Event 4648, level 3.** Explicit credential use. Confirmed in indexed lab alerts.

```xml
<rule id="100143" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4648$</field>
    <description>Windows logon attempted using explicit credentials</description>
  </rule>
```

## Rule 100144

**Event 4776, level 3.** Successful NTLM validation. Confirmed in indexed lab alerts.

```xml
<rule id="100144" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4776$</field>
    <field name="win.eventdata.status">^0x0$</field>
    <description>Windows NTLM credential validation succeeded</description>
  </rule>
```

## Rule 100145

**Event 4624, level 12.** Off-hours built-in Administrator success. Confirmed in indexed lab alerts.

```xml
<rule id="100145" level="12">
    <if_sid>100113</if_sid>
    <time>5 pm - 8 am</time>
    <description>Off-hours Administrator logon: $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress) (logon type $(win.eventdata.logonType))</description>
    <group>authentication_success,</group>
  </rule>
```

## Rule 100146

**Event 4800, level 3.** Workstation lock. Confirmed in indexed lab alerts after the level-0 visibility gap was closed.

```xml
<rule id="100146" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4800$</field>
    <description>Windows workstation locked by $(win.eventdata.targetUserName) on $(win.system.computer)</description>
  </rule>
```

## Rule 100147

**Event 4801, level 3.** Workstation unlock. Confirmed in indexed lab alerts after the level-0 visibility gap was closed.

```xml
<rule id="100147" level="3">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4801$</field>
    <description>Windows workstation unlocked by $(win.eventdata.targetUserName) on $(win.system.computer)</description>
  </rule>
```

## Rule 100148

**Event 4625, level 11.** Repeated off-hours bad-password failures. Replay confirmed the fourth failure from one account and IP. The Administrator sample was synthetic. No fresh live burst is claimed.

```xml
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
```
