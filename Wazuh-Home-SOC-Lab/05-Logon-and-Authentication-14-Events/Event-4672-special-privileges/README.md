# Event 4672 — Special privileges assigned

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4672_Special-Privileges-Assigned/README.md).*

## What it means

Match its Subject Logon ID to the Target Logon ID of 4624 on the same host. SYSTEM and expected administrators are common.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 67028 | 3 | Live alert |

## Generate the event

Sign in with a permitted account that receives sensitive privileges.

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4672} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4672"
```

![Event 4672 in Threat Hunting](images/Screenshot_13.png)

*Event 4672 in Threat Hunting*

![Event 4672 document details, capture 1](images/Screenshot_12.png)

*Event 4672 document details, capture 1*

![Event 4672 document details, capture 2](images/Screenshot_14.png)

*Event 4672 document details, capture 2*

The alert list shows rule 67028. The document details show the account and assigned privileges.

## Interview answer

> Match its Subject Logon ID to the Target Logon ID of 4624 on the same host. SYSTEM and expected administrators are common.
