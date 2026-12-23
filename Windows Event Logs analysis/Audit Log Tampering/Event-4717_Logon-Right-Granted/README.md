# Event ID 4717 — Logon Right Granted

- **Log:** Security
- **Category:** Policy Change
- **Subcategory:** Authentication Policy Change
- **Lab Environment:** Windows Server 2022 — SOCLAB domain controller
- **Lab Status:** ✅ Generated; record 46461

---

## Event Overview

| Field | Detail |
|---|---|
| Event ID | 4717 |
| Event | Logon Right Granted |
| Log location | Windows Logs → Security on the affected computer |
| Audit subcategory | Authentication Policy Change: Success |
| Test account | SOCLAB\alexrivera |
| Test right | SeInteractiveLogonRight |

## What Is Event 4717?

Windows recorded that the **SeInteractiveLogonRight** right was granted for the test account. This is a change to a right assignment, not proof that the account used the right. Inspect the subject, target account SID, right and time before deciding whether the change was authorized.

## Audit Policy Setup

```cmd
auditpol /get /subcategory:"Authentication Policy Change"
```

The effective setting must include **Success**. Check the winning Group Policy after refresh: a local setting can be overwritten.

## Generating the Event — GUI

1. In an isolated domain lab, open **Group Policy Management** and edit the policy applicable to the DC.
2. Open **Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → User Rights Assignment**.
3. Inspect **Allow log on locally** and record its existing entries. Add the dedicated test account to generate an assignment, then remove only that temporary entry to generate a removal.
4. Apply the policy and verify the effective assignment. Preserve all other principals and restore the test state.

The captured record above came from a controlled local-rights test. The GUI screenshots in the Wazuh section may show a related example rather than the identical operation.

## Detecting the Event — Event Viewer

Open **Event Viewer → Windows Logs → Security**, filter for **4717**, and inspect the event's subject, account and right.

![Event 4717 Windows Security evidence](images/4717-Screenshot_8.png)

![Event 4717 Windows Security evidence](images/4717-Screenshot_9.png)

![Event 4717 Windows Security evidence](images/4717-Screenshot_10.png)

## Detecting the Event — PowerShell

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4717} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message |
    Format-List
```

## SOC Analyst Notes

Validate the change against an approved request, identify whether the actor is an administrator or a policy-application computer account, and check whether the right is suitable for the target. A temporary authorized test alone is not evidence of compromise.

[View the corresponding Wazuh lab](../../../Wazuh-Home-SOC-Lab/07-Audit-and-Policy-Change-Events/Event-4717-logon-right-granted/).
