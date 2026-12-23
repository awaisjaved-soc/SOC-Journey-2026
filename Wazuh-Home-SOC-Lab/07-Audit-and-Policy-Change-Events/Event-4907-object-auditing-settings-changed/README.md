# Event 4907 — Object Auditing Settings Changed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4907_Audit-Settings-Object-Changed/README.md).*

## What it means

A folder SACL changed. This records auditing configuration, not deletion or a permission grant. The agent had previously excluded this event.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 60112 | 8 | Live observed: built-in rule 60112, level 8; DC record 46514. |

## Lab setup and generation

The DC folder auditing tab was used to add an audit entry on a test folder. The earlier Security channel query excluded 4907; the exclusion was removed before the captured alert. Rule 60112 is built in, not a custom rule.

### DC configuration and test captures

![Folder auditing entry configured in the DC GUI (4907 test).](images/4906-Screenshot_5.png)

*Folder auditing entry configured in the DC GUI (4907 test).*

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4907} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

![Lab evidence from source 4906/Screenshot_12.png.](images/4906-Screenshot_12.png)

*Lab evidence from source 4906/Screenshot_12.png.*

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4907"
```

## Wazuh alert evidence

![Lab evidence from source 4906/Screenshot_6.png.](images/4906-Screenshot_6.png)

*Lab evidence from source 4906/Screenshot_6.png.*

![Lab evidence from source 4906/Screenshot_7.png.](images/4906-Screenshot_7.png)

*Lab evidence from source 4906/Screenshot_7.png.*

![Lab evidence from source 4906/Screenshot_8.png.](images/4906-Screenshot_8.png)

*Lab evidence from source 4906/Screenshot_8.png.*

![Lab evidence from source 4906/Screenshot_9.png.](images/4906-Screenshot_9.png)

*Lab evidence from source 4906/Screenshot_9.png.*

![Lab evidence from source 4906/Screenshot_10.png.](images/4906-Screenshot_10.png)

*Lab evidence from source 4906/Screenshot_10.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
