# Event 4702 — Scheduled Task Modified

*Part of the [Process & System Events lab](../README.md). See the [Windows-side analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4702_Scheduled-Task-Modified/).*

## What it means

Windows Security Event 4702 records an update to an existing scheduled task when the relevant auditing is effective. A change might be routine administration or something that needs investigation. Review the task, subject and updated content before deciding.

| Windows event | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| 4702 | [100167](../../06-Custom-Detection-Rules-Reference/Rule-100167-Scheduled-Task-Modified.md) | 5 | Live alert for DC record 47622, from a uniquely named lab task. |

## 1. Check audit configuration

Enable success auditing for **Other Object Access Events** in the effective policy. The [Event 4698 setup](../Event-4698-scheduled-task-created/#1-enable-and-verify-auditing) shows the lab's audit configuration.

```powershell
auditpol /get /subcategory:"Other Object Access Events"
```

Check again after Group Policy refresh: domain policy can override local audit settings.

## 2. Modify a lab task

For a task created specifically for testing, Task Scheduler (`taskschd.msc`) can update its action through **Properties → Actions → Edit**. The following command, documented in the Windows-side guide, is another example for an existing task named `EnableTestTask`:

```powershell
Set-ScheduledTask -TaskName 'EnableTestTask' -Action (New-ScheduledTaskAction -Execute 'cmd.exe')
```

Use only the intended test task and check its trigger before editing: changing an action updates what the task may run later. The screenshots below show a **separately named, triggerless test task**; they do not prove the example command above was used for that record.

## 3. Find the event and Wazuh alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4702} -MaxEvents 5 |
    Select-Object TimeCreated, Id, RecordId, Message | Format-List
```

In Wazuh Threat Hunting:

```text
rule.id: "100167"
```

![Wazuh alert list showing 100167 and two separate task updates](images/Screenshot_14.png)
![Subject, task name and new task content](images/Screenshot_15.png)
![Event 4702 and record 47622](images/Screenshot_16.png)
![Task name and new content in the Windows message](images/Screenshot_17.png)

The alert list also shows a Windows Update scheduled task under the computer account. That is a separate event from the Administrator lab task; examine each task and its context independently.

## Analyst notes

- Check the subject account, task path, host and new task content, including its action, trigger and execution context.
- The event shows the new task content; determine the previous state from another reliable source before claiming exactly what changed.
- Correlate with [4698](../Event-4698-scheduled-task-created/), [4699](../Event-4699-scheduled-task-deleted/), [4700](../Event-4700-scheduled-task-enabled/) and [4701](../Event-4701-scheduled-task-disabled/) using task path, host and time.
- An update or a level 5 alert alone does not prove malicious activity or task execution.
