# Event 4906 — CrashOnAuditFail Changed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4906_CrashOnAuditFail-Changed/README.md).*

## What it means

The screenshots show a change to CrashOnAuditFail and its later restoration; do not enable the setting casually because an audit failure can halt the system.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100157 | 8 | Live observed: rule 100157, level 8; record 46513 and later 46515. |

## Lab setup and generation

The captured registry setting and Security events show a temporary change and restoration. Enabling CrashOnAuditFail can halt the host when security auditing fails; do not repeat this test on a production DC.

### DC configuration and test captures

![Lab evidence from source 4906/1.png.](images/4906-1.png)

*Lab evidence from source 4906/1.png.*

![Lab evidence from source 4906/Screenshot_14.png.](images/4906-Screenshot_14.png)

*Lab evidence from source 4906/Screenshot_14.png.*

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4906} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

![Lab evidence from source 4906/Screenshot_11.png.](images/4906-Screenshot_11.png)

*Lab evidence from source 4906/Screenshot_11.png.*

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4906"
```

## Wazuh alert evidence

![Lab evidence from source 4906/Screenshot_1.png.](images/4906-Screenshot_1.png)

*Lab evidence from source 4906/Screenshot_1.png.*

![Lab evidence from source 4906/Screenshot_2.png.](images/4906-Screenshot_2.png)

*Lab evidence from source 4906/Screenshot_2.png.*

![Lab evidence from source 4906/Screenshot_3.png.](images/4906-Screenshot_3.png)

*Lab evidence from source 4906/Screenshot_3.png.*

![Lab evidence from source 4906/Screenshot_4.png.](images/4906-Screenshot_4.png)

*Lab evidence from source 4906/Screenshot_4.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
