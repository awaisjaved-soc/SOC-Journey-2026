# Event 4707 — Domain Trust Removed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4707_Trust-Removed/README.md).*

## What it means

No trust was removed for this capture; preserve existing domain trusts.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | — | — | Pending: requires an existing test trust. |

## Lab status

Pending: requires an existing test trust.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4707} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4707"
```

No screenshot or live alert is claimed for this event.

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
