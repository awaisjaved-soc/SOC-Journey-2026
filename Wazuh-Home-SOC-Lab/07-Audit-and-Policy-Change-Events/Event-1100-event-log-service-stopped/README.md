# Event 1100 — Event Log Service Stopped

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-1100_Event-Log-Service-Stopped/README.md).*

## What it means

Check the Security log for Event 1100 and related System service-health events; investigate surrounding shutdown activity.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security / Eventlog | — | — | Not generated; Windows protects the service. No live Wazuh alert claimed. |

## Lab status

Not generated; Windows protects the service. No live Wazuh alert claimed.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1100} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "1100"
```

No screenshot or live alert is claimed for this event.

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
