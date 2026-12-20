# Event 4634 — Logoff (session ended)

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4634-Logoff/README.md).*

## What it means

Pair with 4624 using the same computer and logon ID. A network session can end almost immediately.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 60137 / 67023 | 3 / 3 | Live alert |

## Generate the event

Sign out of a test session or observe a network session ending.

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4634} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4634"
```

Retained Type 3 records **41459** (4624) and **41461** (4634) on WIN-SOCLAB share the same logon ID. The logoff matched 60137. I found no separate screenshot for 4634 in the supplied folders.

## Interview answer

> Pair with 4624 using the same computer and logon ID. A network session can end almost immediately.
