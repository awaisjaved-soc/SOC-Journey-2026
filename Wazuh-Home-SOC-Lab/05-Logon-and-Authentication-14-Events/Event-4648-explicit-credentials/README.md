# Event 4648 — Explicit credential use

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4648-Logon-Explicit-Credentials/README.md).*

## What it means

Explicit credentials were used in an attempt. Check the process and resulting logon separately.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 100143 | 3 | Live alert |

[Deployed custom XML](../../06-Custom-Detection-Rules-Reference/Phase-2-Authentication-Rules.md#rule-100143)

## Generate the event

Launch PowerShell with the lab test account and enter its password at the prompt.

```cmd
runas.exe /user:SOCLAB\alexrivera "powershell.exe -NoExit"
```

![PowerShell running as the lab test account](images/Screenshot_3.png)

*PowerShell running as the lab test account*

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4648} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

![PowerShell event search and a RunAs logon-rights error from the test](images/Screenshot_2.png)

*PowerShell event search and a RunAs logon-rights error from the test*

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4648"
```

![Event 4648 in Threat Hunting](images/Screenshot_7.png)

*Event 4648 in Threat Hunting*

![Event 4648 document details, capture 1](images/Screenshot_8.png)

*Event 4648 document details, capture 1*

![Event 4648 document details, capture 2](images/Screenshot_9.png)

*Event 4648 document details, capture 2*

The PowerShell capture shows the runas session. The Wazuh capture is a separate explicit-credentials example. A previous RunAs attempt returned error 1385 and still left explicit-credential evidence.

## Interview answer

> Explicit credentials were used in an attempt. Check the process and resulting logon separately.
