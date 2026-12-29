# Event 4689 — A Process Has Exited

*Part of the [Process & System Events lab](../README.md). See also [Windows Event 4689 analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4689_Process-Exited/).*

## What it means

Windows Security event 4689 records a process exit. Review the process path, PID, subject and exit status. Routine exits are common; a short runtime or nonzero status alone does not establish malicious activity.

| Windows log | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| Security | [100160](../../06-Custom-Detection-Rules-Reference/Rule-100160-Process-Exited.md) | 3 | Live alert observed; DC record 47003 and screenshots below. |
| Security | 100161 | 10 | Named-process exit rule deployed and replay-tested; live alert not yet verified. |

## 1. Configure process termination auditing

**Audit Process Termination** is separate from process creation auditing. Enable **Success** in the effective GPO under **Advanced Audit Policy Configuration → Detailed Tracking**.

![Process Creation and Process Termination success auditing in Group Policy](images/Screenshot_24.png)

```powershell
auditpol /get /subcategory:"Process Termination"
```

In this lab, event 4719 showed a locally enabled setting subsequently removed under the computer account. Verify the setting again after GPO refresh rather than assuming a local change survived.

## 2. Generate a process exit

Start Notepad and close it, or use this targeted lab test:

```powershell
$proc = Start-Process notepad.exe -PassThru
Start-Sleep -Seconds 4
Stop-Process -Id $proc.Id -Force
```

![Starting and stopping the specific Notepad process](images/Screenshot_29.png)

## 3. Find the event and alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4689} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, Message
```

```text
rule.id: "100160"
```

![Process exit alerts on rule 100160](images/Screenshot_25.png)
![Decoded 4689 process, account and status fields](images/Screenshot_26.png)
![Windows event message shown in Wazuh](images/Screenshot_27.png)
![Rule 100160 and alert details](images/Screenshot_28.png)
![Notepad exit observed on rule 100160](images/Screenshot_30.png)

The WmiPrvSE event in the detail captures and the Notepad alert are separate events; do not treat them as the same process or a measured runtime.

## Analyst notes

- Pair 4689 `ProcessId` with 4688 `NewProcessId` on the same host; compare process name and time, and account for PID reuse.
- A matching pair can support an estimated duration, but no duration correlation rule is deployed in this lab.
- The 4689 alert itself does not provide the 4688 command line or elevation token; consult the creation event.
- Rule 100161 detects selected names on exit only. Its synthetic replay passed; a fresh live match is still pending.
