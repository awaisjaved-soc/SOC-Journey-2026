# Event 4700 — Scheduled Task Enabled

*Part of the [Process & System Events lab](../README.md). See the [Windows-side analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4700_Scheduled-Task-Enabled/).*

## What it means

Windows Security Event 4700 records a scheduled task being enabled when the relevant auditing is active. Enabling allows the task to run according to its configured triggers; it does not itself prove the task ran. Review the actor, task action and reason for the change.

| Windows event | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| 4700 | [100165](../../06-Custom-Detection-Rules-Reference/Rule-100165-Scheduled-Task-Enabled.md) | 5 | Live lab alert: DC record 47596. |

## 1. Check audit configuration

Enable success auditing for **Other Object Access Events** in the effective policy. The [Event 4698 setup](../Event-4698-scheduled-task-created/#1-enable-and-verify-auditing) shows the lab's audit configuration.

```powershell
auditpol /get /subcategory:"Other Object Access Events"
```

A Group Policy refresh can overwrite local audit settings, so check the effective result after refresh.

## 2. Enable a lab task

Open **Task Scheduler** (`taskschd.msc`), select a disabled lab task and choose **Enable**. The screenshot shows a task named `mian` selected in the GUI.

![Enable option on a disabled task](images/Screenshot_2.png)

The Windows-side guide also documents the following method for an existing, disabled task named `EnableTestTask`:

```powershell
Enable-ScheduledTask -TaskName 'EnableTestTask'
```

Use the name of the intended lab task. The Wazuh alert below is for a separately named test task; it is not evidence that the GUI screenshot or this command generated record 47596.

## 3. Review the Windows event and Wazuh alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4700} -MaxEvents 5 |
    Select-Object TimeCreated, Id, RecordId, Message | Format-List
```

In Wazuh Threat Hunting:

```text
rule.id: "100165"
```

![Rule 100165 in the Wazuh alert list](images/Screenshot_3.png)
![Task and subject fields](images/Screenshot_4.png)
![Event 4700 and record 47596](images/Screenshot_5.png)
![Scheduled task information](images/Screenshot_6.png)
![Task content and event details](images/Screenshot_7.png)
![Rule 100165 and decoded alert](images/Screenshot_8.png)

## Analyst notes

- Check who enabled the task, its path, action, trigger and whether the change was expected.
- Correlate with [4701](../Event-4701-scheduled-task-disabled/) using host, task path and time. A task name can be reused.
- Event 4700 records a configuration change, not execution; use relevant execution telemetry to establish whether it ran.
