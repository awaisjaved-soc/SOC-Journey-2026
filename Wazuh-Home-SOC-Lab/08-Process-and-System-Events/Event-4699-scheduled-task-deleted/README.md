# Event 4699 — Scheduled Task Deleted

*Part of the [Process & System Events lab](../README.md). See the [Windows-side analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4699_Scheduled-Task-Deleted/).*

## What it means

Windows Security Event 4699 records deletion of a scheduled task when the applicable audit setting is enabled. A deletion may be routine cleanup or require investigation depending on the task, actor and surrounding activity.

| Windows event | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| 4699 | [100164](../../06-Custom-Detection-Rules-Reference/Rule-100164-Scheduled-Task-Deleted.md) | 5 | Live alert observed for DC record 47557. |

## 1. Check auditing

Enable **Other Object Access Events** success auditing in the effective policy. The lab verified success and failure auditing; the setup screenshot is in the [4698 guide](../Event-4698-scheduled-task-created/#1-enable-and-verify-auditing).

```powershell
auditpol /get /subcategory:"Other Object Access Events"
```

Verify the effective setting again after a Group Policy refresh because a GPO can override local changes.

## 2. Delete a test task

Open Task Scheduler (`taskschd.msc`), select a task created for the lab, choose **Delete**, and confirm. The following screenshot shows the confirmation for `VisibleNotepadTask`.

![Task Scheduler deletion confirmation](images/a.png)

The Windows-side guide also documents this command for a task specifically named `TestTask4698`:

```powershell
Unregister-ScheduledTask -TaskName 'TestTask4698' -Confirm:$false
```

Only use the command after confirming the task is the intended lab task. The alert screenshots below show a different, uniquely named lab task; they are not proof that the GUI confirmation or this command generated record 47557.

## 3. Find the event and Wazuh alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4699} -MaxEvents 5 |
    Select-Object TimeCreated, Id, RecordId, Message | Format-List
```

In Wazuh Threat Hunting:

```text
rule.id: "100164"
```

![Wazuh deletion alert](images/Screenshot_1.png)
![Deleted task and subject fields](images/Screenshot_2.png)
![Security event message and decoded fields](images/Screenshot_3.png)
![Actor details in the Windows message](images/Screenshot_4.png)
![Task and process information](images/Screenshot_5.png)
![Event record 47557 and related fields](images/Screenshot_6.png)
![Live rule 100164 alert for record 47557](images/Screenshot_7.png)
![Additional task deletion alert results](images/Screenshot_8.png)

## Analyst notes

- Check the task path, account, host and time; find earlier [4698](../Event-4698-scheduled-task-created/) creation or 4702 modification records for context.
- Deletion alone does not tell you whether a task ran or whether the deletion was malicious.
- The Wazuh capture includes two different deleted tasks. Match task name and event record ID before treating evidence as one sequence.
