# Event 4719 — System Audit Policy Changed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4719_Audit-Policy-Changed/README.md).*

## What it means

Additions and removal-only changes have separate alerts. Group Policy can apply several subcategory changes together; inspect each change.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100149 / 100153 | 8 | Live observed: custom rules 100149 and 100153, level 8. |

## Lab setup and generation

Enable or remove a test audit subcategory and check the actual change field. A policy refresh may emit multiple events, including removals. Verify the winning GPO and effective audit settings.

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4719} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4719"
```

## Wazuh alert evidence

![Lab evidence from source 4719/1.png.](images/4719-1.png)

*Lab evidence from source 4719/1.png.*

![Lab evidence from source 4719/Screenshot_1.png.](images/4719-Screenshot_1.png)

*Lab evidence from source 4719/Screenshot_1.png.*

![Lab evidence from source 4719/Screenshot_2.png.](images/4719-Screenshot_2.png)

*Lab evidence from source 4719/Screenshot_2.png.*

![Lab evidence from source 4719/Screenshot_3.png.](images/4719-Screenshot_3.png)

*Lab evidence from source 4719/Screenshot_3.png.*

![Lab evidence from source 4719/Screenshot_4.png.](images/4719-Screenshot_4.png)

*Lab evidence from source 4719/Screenshot_4.png.*

![Lab evidence from source 4719/Screenshot_5.png.](images/4719-Screenshot_5.png)

*Lab evidence from source 4719/Screenshot_5.png.*

![Lab evidence from source 4719/Screenshot_6.png.](images/4719-Screenshot_6.png)

*Lab evidence from source 4719/Screenshot_6.png.*

![Lab evidence from source 4713/Screenshot_9.png.](images/4713-Screenshot_9.png)

*Lab evidence from source 4713/Screenshot_9.png.*

![Lab evidence from source 4713/Screenshot_10.png.](images/4713-Screenshot_10.png)

*Lab evidence from source 4713/Screenshot_10.png.*

![Lab evidence from source 4713/Screenshot_11.png.](images/4713-Screenshot_11.png)

*Lab evidence from source 4713/Screenshot_11.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
