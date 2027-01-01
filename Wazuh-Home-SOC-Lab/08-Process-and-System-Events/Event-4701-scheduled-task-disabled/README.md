# Event 4701 — Scheduled Task Disabled

*Part of the [Process & System Events lab](../README.md). See the [Windows-side analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4701_Scheduled-Task-Disabled/).*

## What it means

Windows Security Event 4701 records a scheduled task being disabled when the applicable auditing is active. Disabling stops the task from being triggered while disabled; it does not necessarily terminate an already running instance. A change can be routine maintenance, so review its context.

| Windows event | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| 4701 | [100166](../../06-Custom-Detection-Rules-Reference/Rule-100166-Scheduled-Task-Disabled.md) | 5 | Live lab alert: DC record 47595. |

## 1. Check audit configuration

Enable success auditing for **Other Object Access Events** in the effective policy. The [Event 4698 setup](../Event-4698-scheduled-task-created/#1-enable-and-verify-auditing) shows the lab's audit configuration.

```powershell
auditpol /get /subcategory:"Other Object Access Events"
```

Confirm the setting after Group Policy refresh because local audit configuration can be overridden.

## 2. Disable a lab task

Open **Task Scheduler** (`taskschd.msc`), select the intended lab task and choose **Disable**. The GUI captures show a task named `mian`.

![Disable option on the lab task](images/a.png)
![Task Scheduler showing the disabled state](images/Screenshot_1.png)

The Windows-side guide also documents this method for an existing lab task:

```powershell
Disable-ScheduledTask -TaskName 'EnableTestTask'
```

Confirm the task name before running the command. The Wazuh alert below is for a separately named test task; it is not evidence that the GUI screenshot or this command generated record 47595.

## 3. Review the Windows event and Wazuh alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4701} -MaxEvents 5 |
    Select-Object TimeCreated, Id, RecordId, Message | Format-List
```

In Wazuh Threat Hunting:

```text
rule.id: "100166"
```

![Rule 100166 in the Wazuh alert list](images/Screenshot_9.png)
![Subject and task fields](images/Screenshot_10.png)
![Event 4701 and record 47595](images/Screenshot_11.png)
![Task information and event record](images/Screenshot_12.png)
![Rule 100166 and decoded alert](images/Screenshot_13.png)

## Analyst notes

- Review the actor, task path, host and scheduled action. Disabling a monitoring task may deserve additional investigation, but the alert alone does not establish intent.
- Correlate with creation [4698](../Event-4698-scheduled-task-created/), deletion [4699](../Event-4699-scheduled-task-deleted/) and [4700](../Event-4700-scheduled-task-enabled/) on the same host and task path.
- The 4700 and 4701 screenshots show the same uniquely named test task, with separate event records. The GUI screenshots show a different task.
