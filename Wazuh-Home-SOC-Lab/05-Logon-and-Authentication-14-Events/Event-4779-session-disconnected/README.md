# Event 4779 — Session disconnected

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4779_Session-Disconnected/README.md).*

## What it means

A disconnect can leave a session running. Check for a subsequent reconnect or sign-out.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 60108 | 3 | Live alert |

## Generate the event

Disconnect the RDP connection while keeping the server session signed in.

![Remote Desktop disconnect confirmation](images/1.png)

*Remote Desktop disconnect confirmation*

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4779} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4779"
```

![Event 4779 in Threat Hunting](images/Screenshot_1.png)

*Event 4779 in Threat Hunting*

![Event 4779 document details, capture 1](images/Screenshot_2.png)

*Event 4779 document details, capture 1*

![Event 4779 document details, capture 2](images/Screenshot_3.png)

*Event 4779 document details, capture 2*

![Event 4779 document details, capture 3](images/Screenshot_4.png)

*Event 4779 document details, capture 3*

![Event 4779 document details, capture 4](images/Screenshot_5.png)

*Event 4779 document details, capture 4*

![Event 4779 document details, capture 5](images/Screenshot_6.png)

*Event 4779 document details, capture 5*

The disconnect prompt shows what action was taken. Rule 60108 fired and the raw event ID identifies a disconnect.

## Interview answer

> A disconnect can leave a session running. Check for a subsequent reconnect or sign-out.
