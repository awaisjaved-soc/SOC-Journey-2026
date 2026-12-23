# Event 4717 — Logon Right Granted

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4717_Logon-Right-Granted/README.md).*

## What it means

SeInteractiveLogonRight was granted to alexrivera for a controlled test; review target SID and access right.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100151 | 8 | Live observed: rule 100151, level 8; DC record 46461. |

## Lab setup and generation

In the isolated lab, a test account was granted and then removed from the corresponding local security right. Preserve existing principals and restore the original assignment after the test. Audit Authorization Policy Change success for 4704/4705; Audit Authentication Policy Change success for 4717/4718.

### DC configuration and test captures

![Lab evidence from source 4717/Screenshot_6.png.](images/4717-Screenshot_6.png)

*Lab evidence from source 4717/Screenshot_6.png.*

![Lab evidence from source 4717/Screenshot_7.png.](images/4717-Screenshot_7.png)

*Lab evidence from source 4717/Screenshot_7.png.*

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4717} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4717"
```

## Wazuh alert evidence

![Lab evidence from source 4717/Screenshot_1.png.](images/4717-Screenshot_1.png)

*Lab evidence from source 4717/Screenshot_1.png.*

![Lab evidence from source 4717/Screenshot_2.png.](images/4717-Screenshot_2.png)

*Lab evidence from source 4717/Screenshot_2.png.*

![Lab evidence from source 4717/Screenshot_3.png.](images/4717-Screenshot_3.png)

*Lab evidence from source 4717/Screenshot_3.png.*

![Lab evidence from source 4717/Screenshot_4.png.](images/4717-Screenshot_4.png)

*Lab evidence from source 4717/Screenshot_4.png.*

![Lab evidence from source 4717/Screenshot_5.png.](images/4717-Screenshot_5.png)

*Lab evidence from source 4717/Screenshot_5.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
