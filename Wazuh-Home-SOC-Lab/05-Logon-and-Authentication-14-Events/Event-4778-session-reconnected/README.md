# Event 4778 — Session reconnected

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4778_Session-Reconnected/README.md).*

## What it means

An existing session reconnected. Client address, session name and logon ID help establish context.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 60108 | 3 | Live alert |

## Generate the event

Reconnect to an existing disconnected Remote Desktop session.

```cmd
mstsc.exe /v:WIN-SOCLAB
```

![Remote Desktop client used for the reconnect](images/Screenshot_6.png)

*Remote Desktop client used for the reconnect*

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4778} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4778"
```

![Event 4778 in Threat Hunting](images/Screenshot_1.png)

*Event 4778 in Threat Hunting*

![Event 4778 document details, capture 1](images/Screenshot_2.png)

*Event 4778 document details, capture 1*

![Event 4778 document details, capture 2](images/Screenshot_3.png)

*Event 4778 document details, capture 2*

![Event 4778 document details, capture 3](images/Screenshot_4.png)

*Event 4778 document details, capture 3*

![Event 4778 document details, capture 4](images/Screenshot_5.png)

*Event 4778 document details, capture 4*

The expanded record shows the client address and RDP session. The generic rule 60108 also handles disconnects.

## Interview answer

> An existing session reconnected. Client address, session name and logon ID help establish context.
