# Event 4739 — Domain Policy Changed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4739_Domain-Policy-Changed/README.md).*

## What it means

The test changed the account lockout threshold from 5 to 6 and back to 5. Inspect populated changed attributes and the actor.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100156 | 8 | Live observed: rule 100156, level 8; DC records 46501 and 46502. |

## Lab setup and generation

In the isolated lab the lockout threshold was changed from 5 to 6 and restored to 5. The Security event identifies the changed field; SYSTEM or the computer account can reflect policy application.

### DC configuration and test captures

![Lab evidence from source 4739/s.png.](images/4739-s.png)

*Lab evidence from source 4739/s.png.*

![Lab evidence from source 4739/Screenshot_6.png.](images/4739-Screenshot_6.png)

*Lab evidence from source 4739/Screenshot_6.png.*

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4739} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

![Lab evidence from source 4739/Screenshot_7.png.](images/4739-Screenshot_7.png)

*Lab evidence from source 4739/Screenshot_7.png.*

![Lab evidence from source 4739/Screenshot_8.png.](images/4739-Screenshot_8.png)

*Lab evidence from source 4739/Screenshot_8.png.*

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4739"
```

## Wazuh alert evidence

![Lab evidence from source 4739/Screenshot_1.png.](images/4739-Screenshot_1.png)

*Lab evidence from source 4739/Screenshot_1.png.*

![Lab evidence from source 4739/Screenshot_2.png.](images/4739-Screenshot_2.png)

*Lab evidence from source 4739/Screenshot_2.png.*

![Lab evidence from source 4739/Screenshot_3.png.](images/4739-Screenshot_3.png)

*Lab evidence from source 4739/Screenshot_3.png.*

![Lab evidence from source 4739/Screenshot_4.png.](images/4739-Screenshot_4.png)

*Lab evidence from source 4739/Screenshot_4.png.*

![Lab evidence from source 4739/Screenshot_5.png.](images/4739-Screenshot_5.png)

*Lab evidence from source 4739/Screenshot_5.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
