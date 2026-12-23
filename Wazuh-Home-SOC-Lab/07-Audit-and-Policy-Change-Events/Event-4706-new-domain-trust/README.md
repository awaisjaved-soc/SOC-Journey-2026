# Event 4706 — New Domain Trust Created

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4706_New-Trust-Created/README.md).*

## What it means

No second-domain trust was created for this capture; validate the audit policy and Wazuh mapping when a suitable lab exists.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | — | — | Pending: a second domain and an authorized trust are needed. |

## Lab status

Pending: a second domain and an authorized trust are needed.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4706} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4706"
```

No screenshot or live alert is claimed for this event.

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
