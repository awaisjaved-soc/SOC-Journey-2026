# Event 4801 — Workstation unlocked

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4801_Workstation-Unlocked/README.md).*

## What it means

An existing session unlocked. Compare the same host, logon ID and session ID with 4800.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 100147 | 3 | Live after gap fixed |

[Deployed custom XML](../../06-Custom-Detection-Rules-Reference/Phase-2-Authentication-Rules.md#rule-100147)

## Generate the event

Unlock the existing lab session using its usual sign-in method.

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4801} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4801"
```

![Event 4801 in Threat Hunting](images/1.png)

*Event 4801 in Threat Hunting*

![Event 4801 document details, capture 1](images/Screenshot_1.png)

*Event 4801 document details, capture 1*

![Event 4801 document details, capture 2](images/Screenshot_2.png)

*Event 4801 document details, capture 2*

![Event 4801 document details, capture 3](images/Screenshot_3.png)

*Event 4801 document details, capture 3*

The dashboard shows live 100147 alerts. The recorded lock and unlock samples share the same host, account, logon ID and session ID.

## Interview answer

> An existing session unlocked. Compare the same host, logon ID and session ID with 4800.
