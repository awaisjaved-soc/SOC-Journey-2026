# Event 4718 — Logon Right Removed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4718_Logon-Right-Removed/README.md).*

## What it means

SeInteractiveLogonRight was removed after the test; review the account, right and surrounding policy changes.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100152 | 8 | Live observed: rule 100152, level 8; DC record 46462. |

## Lab setup and generation

In the isolated lab, a test account was granted and then removed from the corresponding local security right. Preserve existing principals and restore the original assignment after the test. Audit Authorization Policy Change success for 4704/4705; Audit Authentication Policy Change success for 4717/4718.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4718} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4718"
```

## Wazuh alert evidence

![Lab evidence from source 4718/Screenshot_3.png.](images/4718-Screenshot_3.png)

*Lab evidence from source 4718/Screenshot_3.png.*

![Lab evidence from source 4718/Screenshot_4.png.](images/4718-Screenshot_4.png)

*Lab evidence from source 4718/Screenshot_4.png.*

![Lab evidence from source 4718/Screenshot_5.png.](images/4718-Screenshot_5.png)

*Lab evidence from source 4718/Screenshot_5.png.*

![Lab evidence from source 4718/Screenshot_6.png.](images/4718-Screenshot_6.png)

*Lab evidence from source 4718/Screenshot_6.png.*

![Lab evidence from source 4718/Screenshot_7.png.](images/4718-Screenshot_7.png)

*Lab evidence from source 4718/Screenshot_7.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
