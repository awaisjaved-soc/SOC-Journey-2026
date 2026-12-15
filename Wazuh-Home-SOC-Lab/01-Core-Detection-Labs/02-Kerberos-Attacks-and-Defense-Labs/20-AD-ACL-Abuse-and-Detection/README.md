# Lab 20 — Active Directory ACL (`nTSecurityDescriptor`) Abuse & Detection in Wazuh SIEM

## Overview
In mature Active Directory environments, SOC teams closely monitor privileged group membership changes such as `Domain Admins` additions (`Event ID 4728`). To evade group-membership alerts, advanced adversaries instead modify an object's **Access Control List (ACL)** — stored in the Active Directory **`nTSecurityDescriptor`** attribute — granting a low-privilege account **`GenericAll` (`GA`)** or **`WriteDACL`** permissions over a sensitive group, `AdminSDHolder`, `krbtgt`, or the Domain Root (`DC=`).

Because the low-privilege user never appears in `Get-ADGroupMember "Domain Admins"`, this creates a **silent persistence backdoor** that survives admin password resets.

This lab demonstrates the full **Purple-Team lifecycle** of AD ACL modification on a Windows Server 2022 Domain Controller (`WIN-SOCLAB.soclab.local`) and builds a high-fidelity **Wazuh 4.14.5** custom detection rule (**Rule `100142`**, Level 12) — including two real-world detection-engineering pitfalls solved live during execution:
1. **Windows AD Audit SACL Blind Spot:** Enabling `auditpol` alone does not emit `Event ID 5136` unless the target AD object carries an explicit Audit SACL (`WriteDacl, WriteProperty`).
2. **Wazuh Rule Shadowing (`60103` → `60229`):** Built-in Wazuh Rule **`60229`** (*"A directory service object was modified"*) matches `Event ID 5136` first and silently shadows child rules anchored on `60103`. Anchoring `100142` on `<if_sid>60229</if_sid>` resolved the shadowing cleanly.

---

## MITRE ATT&CK Mapping
| Tactic | Technique | ID |
|---|---|---|
| Defense Evasion | File and Directory Permissions Modification: Windows File and Directory Permissions Modification | `T1222.001` |
| Persistence / Privilege Escalation | Account Manipulation | `T1098` |
| Discovery | Account Discovery: Domain Account (LDAP Verification) | `T1087.002` |

---

## Lab Environment
- **Domain Controller:** `WIN-SOCLAB.soclab.local` (`192.168.100.167`) — Windows Server 2022, Wazuh Agent `4.14.5` (`ID 002`)
- **Attacker & Wazuh SIEM:** Kali Linux (`192.168.100.168`, `single-node-wazuh.manager-1`)
- **Low-Privilege Test Account:** `acl.tester@soclab.local` (normal `Domain Users` only)
- **Protected Target Group:** `Tier0-Test-Group` (`CN=Tier0-Test-Group,CN=Users,DC=soclab,DC=local`)

---

## Step 1: Enable `Directory Service Changes` Auditing (`WIN-SOCLAB`)
By default, fresh Windows Server installations do not audit AD object attribute modifications. Enable **Directory Service Changes** (`Event ID 5136`):

```powershell
auditpol /get /subcategory:"Directory Service Changes"
auditpol /set /subcategory:"Directory Service Changes" /success:enable /failure:enable
```

![Enable Directory Service Changes auditing via auditpol](screenshots/Screenshot_1.png)

---

## Step 2: Create Test User & Safe Target Group (`WIN-SOCLAB`)
Create a low-privilege test account (`acl.tester`) and a dedicated Tier-0 test group (`Tier0-Test-Group`) so we can safely test ACL abuse without altering production `Domain Admins`:

```powershell
Import-Module ActiveDirectory

New-ADUser -Name "acl.tester" -SamAccountName "acl.tester" `
  -UserPrincipalName "acl.tester@soclab.local" `
  -AccountPassword (ConvertTo-SecureString "[REDACTED]" -AsPlainText -Force) `
  -Enabled $true

New-ADGroup -Name "Tier0-Test-Group" -GroupScope Global -GroupCategory Security
```

![Create low-priv account acl.tester and target group Tier0-Test-Group](screenshots/Screenshot_2.png)

### Immediate Baseline Detections in Wazuh
Wazuh immediately detects both the off-hours account creation (**Rule `100109`**, Level 10, `Event ID 4720`) and the new security-enabled global group creation (**Rule `60140`**, Level 5, `Event ID 4727`):

![Wazuh Rule 100109 off-hours account creation alert](screenshots/Screenshot_3.png)
![Wazuh Rule 100109 Document Details for Event 4720 acl.tester](screenshots/Screenshot_4.png)
![Wazuh Rule 60140 Security Enabled Global Group Created Event 4727](screenshots/Screenshot_13.png)
![Wazuh Event 4727 Document Details for Tier0-Test-Group](screenshots/Screenshot_14.png)
![Wazuh Event 4727 Subject Administrator SID -500](screenshots/Screenshot_15.png)
![Wazuh Event 4727 New Group Tier0-Test-Group SID -1142](screenshots/Screenshot_16.png)

---

## Step 3: Remote LDAP Target Verification from Kali Linux (`192.168.100.168`)
Verify from Kali Linux that the low-privilege user `acl.tester` can query Active Directory over LDAP and resolve `Tier0-Test-Group`'s exact Distinguished Name:

```bash
ldapsearch -x -H ldap://192.168.100.167 \
  -D "acl.tester@soclab.local" -w '[REDACTED]' \
  -b "DC=soclab,DC=local" "(cn=Tier0-Test-Group)" distinguishedName member
```

![Kali ldapsearch resolving Tier0-Test-Group DN](screenshots/Screenshot_5.png)

Wazuh also flags `acl.tester`'s off-hours network logon (`LogonType: 3` from Kali `192.168.100.168`) via custom **Rule `100115`** (Level 12):

![Wazuh Rule 100115 off-hours logon by acl.tester from Kali](screenshots/Screenshot_6.png)

---

## Step 4: Closing the AD Audit SACL Blind Spot (`WIN-SOCLAB`)
During testing, `dsacls` initially produced `Event ID 4737` (*"A security-enabled global group was changed"*) without `Event ID 5136`:

![Wazuh Event 4737 global group changed before Audit SACL](screenshots/Screenshot_7.png)

**Why?** In Active Directory, `auditpol` alone is not enough — the target object must also have an **Audit SACL** configured for `WriteDacl` and `WriteProperty`. Applying the SACL on `Tier0-Test-Group` immediately unlocks full `Event ID 5136` telemetry:

```powershell
$dn = "AD:\CN=Tier0-Test-Group,CN=Users,DC=soclab,DC=local"
$acl = Get-Acl -Path $dn -Audit
$sid = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0") # Everyone
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
  $sid,
  [System.DirectoryServices.ActiveDirectoryRights]"WriteDacl,WriteProperty",
  [System.Security.AccessControl.AuditFlags]"Success"
)
$acl.AddAuditRule($rule)
Set-Acl -Path $dn -AclObject $acl
```

---

## Step 5: Silent ACL Backdoor Trigger (`dsacls` — `GenericAll`)
Grant `SOCLAB\acl.tester` **`GenericAll` (`GA` = FULL CONTROL)** on `Tier0-Test-Group` without adding `acl.tester` to the group's membership:

```cmd
dsacls "CN=Tier0-Test-Group,CN=Users,DC=soclab,DC=local" /G "SOCLAB\acl.tester:GA"
```

Notice `Allow SOCLAB\acl.tester FULL CONTROL` now appears directly inside the group's Access List (DACL):

![dsacls granting FULL CONTROL to SOCLAB\acl.tester on Tier0-Test-Group](screenshots/Screenshot_8.png)

Verify `Event ID 5136` generation in Windows Security Log:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136} -MaxEvents 5 |
  Format-List TimeCreated, Id, Message
```

![Windows Event Viewer Event ID 5136 output](screenshots/Screenshot_9.png)

---

## Step 6: Custom Wazuh Detection Rule `100142` (Fixing Shadowing `60103` → `60229`)

### The Rule Shadowing Lesson
Initially, Rule `100142` used `<if_sid>60103</if_sid>`, which did **not** fire because Wazuh's built-in **Rule `60229`** (*"A directory service object was modified"*, Level 4) already matched `Event ID 5136` first. Updating the parent to **`<if_sid>60229</if_sid>`** resolved the shadowing immediately.

### Final Production Rule (`/var/ossec/etc/rules/local_rules.xml`)
```xml
<group name="windows,active_directory,acl_abuse,">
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
</group>
```

Validate XML syntax and restart Wazuh Manager:
```bash
sudo docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t
sudo docker restart single-node-wazuh.manager-1
```

### Live Wazuh Detection Proof (`Rule 100142` — Level 12)
Searching `100142` in **Wazuh Dashboard → Threat Hunting** confirms **4 live Level 12 alerts** capturing the exact `nTSecurityDescriptor` modification, full SDDL `attributeValue` (including `acl.tester`'s SID `-1141`), target `objectDN`, and actor (`Administrator`, SID `-500`):

![Wazuh Rule 100142 Level 12 firing 4 hits in Threat Hunting](screenshots/Screenshot_10.png)
![Wazuh Rule 100142 Document Details showing nTSecurityDescriptor and SDDL](screenshots/Screenshot_11.png)
![Wazuh Rule 100142 Event Message showing Subject Administrator SID -500](screenshots/Screenshot_12.png)

---

## Step 7: Cleanup & Blue Team Hardening

### Lab Cleanup (`WIN-SOCLAB`)
```cmd
dsacls "CN=Tier0-Test-Group,CN=Users,DC=soclab,DC=local" /R "SOCLAB\acl.tester"
```
```powershell
Remove-ADGroup -Identity "Tier0-Test-Group" -Confirm:$false
Remove-ADUser -Identity "acl.tester" -Confirm:$false
```

### Production Blue Team Remediation
1. **Enforce `Directory Service Changes` (`5136`) via GPO** across all Domain Controllers, paired with explicit Audit SACLs on Tier-0 containers (`Domain Admins`, `Enterprise Admins`, `AdminSDHolder`, `krbtgt`, and the Domain Root `DC=`).
2. **Audit Tier-0 ACLs regularly** (using `dsacls`, BloodHound, or PingCastle) to ensure no non-Tier-0 or helpdesk accounts hold `GenericAll`, `WriteDACL`, `WriteOwner`, or replication rights.
3. **Alert Immediately on `Rule 100142`:** Route Level 12 `nTSecurityDescriptor` alerts on Tier-0 objects directly to real-time SOC notification channels (Slack / Discord / Telegram).
