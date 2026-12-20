# Event 4647 — User-initiated logoff

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4647-User-Initiated-Logoff/README.md).*

## What it means

The account requested sign-out. A matching 4634 records the session ending.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 60137 | 3 | Live alert |

## Generate the event

Sign out from **Start → account → Sign out** in the test session.

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4647} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4647"
```

![Event 4647 in Threat Hunting](images/Screenshot_1.png)

*Event 4647 in Threat Hunting*

![Event 4647 document details, capture 1](images/Screenshot_2.png)

*Event 4647 document details, capture 1*

![Event 4647 document details, capture 2](images/Screenshot_3.png)

*Event 4647 document details, capture 2*

Rule 60137 has a generic logoff label. The expanded record identifies 4647 and the test account.

## Interview answer

> The account requested sign-out. A matching 4634 records the session ending.
