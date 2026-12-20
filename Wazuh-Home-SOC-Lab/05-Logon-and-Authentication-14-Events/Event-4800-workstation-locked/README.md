# Event 4800 — Workstation locked

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4800_Workstation-Locked/README.md).*

## What it means

Routine lock telemetry. Match host, logon ID and session ID to correlate an unlock.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 100146 | 3 | Live after gap fixed |

[Deployed custom XML](../../06-Custom-Detection-Rules-Reference/Phase-2-Authentication-Rules.md#rule-100146)

## Generate the event

Choose **Lock** from the account menu inside the lab session.

![Windows session at the lock screen](images/Screenshot_4.png)

*Windows session at the lock screen*

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4800} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4800"
```

![Event 4800 in Threat Hunting](images/Screenshot_1.png)

*Event 4800 in Threat Hunting*

![Event 4800 document details, capture 1](images/Screenshot_2.png)

*Event 4800 document details, capture 1*

![Event 4800 document details, capture 2](images/Screenshot_3.png)

*Event 4800 document details, capture 2*

The expanded live alert shows 4800 and custom rule 100146. Before the rule was added, saved 4800 and 4801 events matched level-0 parent 60103, below the alert threshold.

## Interview answer

> Routine lock telemetry. Match host, logon ID and session ID to correlate an unlock.
