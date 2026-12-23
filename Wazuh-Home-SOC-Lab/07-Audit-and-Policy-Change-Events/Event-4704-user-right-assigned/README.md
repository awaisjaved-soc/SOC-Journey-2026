# Event 4704 — User Right Assigned

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4704_User-Right-Assigned/README.md).*

## What it means

SeTimeZonePrivilege was temporarily granted to alexrivera and then removed. Privileges differ from logon rights.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100154 | 8 | Live observed: rule 100154, level 8; DC record 46463. |

## Lab setup and generation

In the isolated lab, a test account was granted and then removed from the corresponding local security right. Preserve existing principals and restore the original assignment after the test. Audit Authorization Policy Change success for 4704/4705; Audit Authentication Policy Change success for 4717/4718.

### DC configuration and test captures

![Lab evidence from source 4704/1.png.](images/4704-1.png)

*Lab evidence from source 4704/1.png.*

![Lab evidence from source 4704/Screenshot_1.png.](images/4704-Screenshot_1.png)

*Lab evidence from source 4704/Screenshot_1.png.*

![Lab evidence from source 4704/Screenshot_2.png.](images/4704-Screenshot_2.png)

*Lab evidence from source 4704/Screenshot_2.png.*

![Lab evidence from source 4704/Screenshot_10.png.](images/4704-Screenshot_10.png)

*Lab evidence from source 4704/Screenshot_10.png.*

The GUI images show a separate **Change the system time** example; the recorded test event below shows **SeTimeZonePrivilege**. They are related user-right examples, not the same action.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4704} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4704"
```

## Wazuh alert evidence

![Lab evidence from source 4704/Screenshot_6.png.](images/4704-Screenshot_6.png)

*Lab evidence from source 4704/Screenshot_6.png.*

![Lab evidence from source 4704/Screenshot_7.png.](images/4704-Screenshot_7.png)

*Lab evidence from source 4704/Screenshot_7.png.*

![Lab evidence from source 4704/Screenshot_8.png.](images/4704-Screenshot_8.png)

*Lab evidence from source 4704/Screenshot_8.png.*

![Lab evidence from source 4704/Screenshot_9.png.](images/4704-Screenshot_9.png)

*Lab evidence from source 4704/Screenshot_9.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
