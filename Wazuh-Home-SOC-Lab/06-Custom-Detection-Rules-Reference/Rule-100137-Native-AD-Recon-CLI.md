# Rule 100137 — Native Windows AD Recon CLI (Sysmon Event 1)

- **Level:** 10
- **Status:** **TESTED** (Lab 18)
- **MITRE ATT&CK:** `T1087.002`, `T1069.002`

## Purpose
Detects execution of native Windows AD enumeration binaries (`net.exe`, `nltest.exe`, `dsquery.exe`, `dsget.exe`, `adfind.exe`) with domain/delegation/SPN recon arguments.

## XML Definition
```xml
<rule id="100137" level="10">
  <if_sid>61603</if_sid>
  <field name="win.eventdata.image" type="pcre2">(?i)\\(net|nltest|dsquery|dsget|adfind)\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)(group|user|domain|groupmember|dclist|trusted|delegate|spn)</field>
  <description>AD enumeration command executed (possible domain recon): $(win.eventdata.commandLine)</description>
  <mitre>
    <id>T1087.002</id>
    <id>T1069.002</id>
  </mitre>
  <group>ad_enumeration,recon,</group>
</rule>
```
