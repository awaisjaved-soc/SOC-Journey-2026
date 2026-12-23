# Event 4705 — User Right Removed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4705_User-Right-Removed/README.md).*

## What it means

Removal of SeTimeZonePrivilege from alexrivera restored the test state.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100155 | 8 | Live observed: rule 100155, level 8; DC record 46464. |

## Lab setup and generation

In the isolated lab, a test account was granted and then removed from the corresponding local security right. Preserve existing principals and restore the original assignment after the test. Audit Authorization Policy Change success for 4704/4705; Audit Authentication Policy Change success for 4717/4718.

### DC configuration and test captures

![Lab evidence from source 4705/1.png.](images/4705-1.png)

*Lab evidence from source 4705/1.png.*

![Lab evidence from source 4705/Screenshot_1.png.](images/4705-Screenshot_1.png)

*Lab evidence from source 4705/Screenshot_1.png.*

The GUI images show a separate **Change the system time** example; the recorded test event below shows **SeTimeZonePrivilege**. They are related user-right examples, not the same action.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4705} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4705"
```

## Wazuh alert evidence

![Lab evidence from source 4705/Screenshot_5.png.](images/4705-Screenshot_5.png)

*Lab evidence from source 4705/Screenshot_5.png.*

![Lab evidence from source 4705/Screenshot_6.png.](images/4705-Screenshot_6.png)

*Lab evidence from source 4705/Screenshot_6.png.*

![Lab evidence from source 4705/Screenshot_7.png.](images/4705-Screenshot_7.png)

*Lab evidence from source 4705/Screenshot_7.png.*

![Lab evidence from source 4705/Screenshot_8.png.](images/4705-Screenshot_8.png)

*Lab evidence from source 4705/Screenshot_8.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
