# Event 1102 — Security Audit Log Cleared

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-1102_Audit-Log-Cleared/README.md).*

## What it means

Security log clear can be administrative or suspicious. Correlate the subject and maintenance window; clearing destroys local evidence.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security / Eventlog | 100108 | 12 | Live observed: rule 100108, level 12. |

## Lab status

Live observed: rule 100108, level 12.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "1102"
```

## Wazuh alert evidence

![Lab evidence from source 1102/Screenshot_1.png.](images/1102-Screenshot_1.png)

*Lab evidence from source 1102/Screenshot_1.png.*

![Lab evidence from source 1102/Screenshot_2.png.](images/1102-Screenshot_2.png)

*Lab evidence from source 1102/Screenshot_2.png.*

![Lab evidence from source 1102/Screenshot_3.png.](images/1102-Screenshot_3.png)

*Lab evidence from source 1102/Screenshot_3.png.*

![Lab evidence from source 1102/Screenshot_4.png.](images/1102-Screenshot_4.png)

*Lab evidence from source 1102/Screenshot_4.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
