# Rule 100140 — RBCD Prep: Computer Account Created (Event 4741)

- **Level:** 10
- **Status:** **TESTED** (Lab 19)
- **MITRE ATT&CK:** `T1136.002`

## Purpose
Detects creation of a new computer account in Active Directory (Event ID `4741`, child of built-in rule `60121`) — the primary prerequisite for Resource-Based Constrained Delegation (RBCD) attacks when performed by non-IT/low-privilege users.

## XML Definition
```xml
<rule id="100140" level="10">
  <if_sid>60121</if_sid>
  <field name="win.system.eventID">^4741$</field>
  <description>RBCD Prep: Computer account created ($(win.eventdata.targetUserName)) by $(win.eventdata.subjectUserName)</description>
  <mitre>
    <id>T1136.002</id>
  </mitre>
  <group>rbcd,kerberos,</group>
</rule>
```

## Live Test Evidence (Wazuh SIEM)
![Wazuh 100140 RBCD Prep alert](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/19-RBCD-Attack-and-Detection/screenshots/Screenshot_17.png)
![Wazuh 100140 details](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/19-RBCD-Attack-and-Defense-Labs/screenshots/Screenshot_18.png)
