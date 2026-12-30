# Event 4698 — Scheduled Task Created

*Part of the [Process & System Events lab](../README.md). See the [Windows-side analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4698_Scheduled-Task-Created/).*

## What it means

Windows Security Event 4698 records creation of a scheduled task when the appropriate auditing is enabled. A task can run a program according to its trigger and settings. Creation does not prove it ran, and a task can be legitimate administration or application activity.

| Windows event | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| 4698 | 60228 | 4 | Live Wazuh alert observed. Record 47517 shows the lab task `\main`. |

## 1. Enable and verify auditing

The lab used **Other Object Access Events** auditing. The capture shows success and failure enabled after policy refresh. A domain GPO can overwrite local changes, so check the effective setting after refresh.

```powershell
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
gpupdate /force
auditpol /get /subcategory:"Other Object Access Events"
```

![Enable and check Other Object Access Events auditing](images/a.png)

## 2. Create and inspect a lab task

In Task Scheduler (`taskschd.msc`), create a test task with a Notepad action and inspect it in Task Scheduler Library. The following PowerShell example from the Windows analysis guide creates an at-logon lab task; it will be scheduled to run at logon. Use a unique task name and remove the test task after the exercise.

```powershell
$action = New-ScheduledTaskAction -Execute 'notepad.exe'
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName 'TestTask4698' -Action $action -Trigger $trigger -Description 'SOC Lab Test Task'
```

![Task Scheduler with lab task main selected](images/Screenshot_1.png)
![Task Scheduler showing TestTask4698](images/Screenshot_2.png)
![Task Scheduler showing VisibleNotepadTask](images/Screenshot_3.png)

The screenshots show multiple tasks. The Wazuh event expanded below is specifically for `\main`; do not assume the other task names are the same event.

## 3. Find the event and Wazuh alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698} -MaxEvents 5 |
    Select-Object TimeCreated, Id, RecordId, Message | Format-List
```

In Wazuh Threat Hunting:

```text
data.win.system.eventID: "4698"
```

![Wazuh scheduled-task creation alerts on rule 60228](images/Screenshot_4.png)
![Task name, subject and task XML fields](images/Screenshot_5.png)
![Windows Security event details](images/Screenshot_6.png)
![Task content in the alert](images/Screenshot_7.png)
![Record 47517 showing the Notepad task action](images/Screenshot_8.png)

## Analyst notes

- Review the subject account, task name, host, action, arguments, trigger and execution context in the task content.
- Correlate with [4699](../Event-4699-scheduled-task-deleted/) and task state or modification events by host, task path and time. A name can be reused, so check context.
- The action shown in the alert is Notepad. A task creation alert is evidence to investigate, not proof of compromise or execution.
