# Process & System Events — Wazuh Home SOC Lab

This section maps process telemetry from the Windows Server 2022 domain controller to Wazuh 4.14.5. Event creation on Windows and an indexed Wazuh alert are separate observations.

| Event | Meaning | Wazuh rule | Evidence |
|---|---|---|---|
| [4688](Event-4688-process-created/) | Process created | 67027, 100158, 100159 | Built-in process telemetry and both custom rules observed live. The 100158 test used renamed benign executables. |
| [4689](Event-4689-process-exited/) | Process exited | 100160 | Live observed at level 3. Rule 100161 for named-tool exit was replay-tested; live verification remains pending. |
| [4103](Event-4103-powershell-module-logging/) | PowerShell module activity | 100162, 100163 | 100162 live observed; 100163 synthetic replay only. |
| [4104](Event-4104-powershell-script-block-logging/) | PowerShell script block | 91815 | Live process-discovery alert observed; review script context. |
| [4698](Event-4698-scheduled-task-created/) | Scheduled task created | 60228 | Live alert observed; task content includes action. |
| [4699](Event-4699-scheduled-task-deleted/) | Scheduled task deleted | 100164 | Live alert observed for DC record 47557. |
| [4700](Event-4700-scheduled-task-enabled/) | Scheduled task enabled | 100165 | Live alert observed; DC record 47596. |
| [4701](Event-4701-scheduled-task-disabled/) | Scheduled task disabled | 100166 | Live alert observed; DC record 47595. |
| [4702](Event-4702-scheduled-task-modified/) | Scheduled task modified | 100167 | Live alert observed; DC record 47622. |

Process creation and termination are separate audit subcategories. Keep success auditing enabled in the effective GPO; a policy refresh can overwrite a local `auditpol` change. Both events are potentially high-volume and are useful for investigation even when routine activity is not suspicious.

The records can be investigated together using the host, process name, PID and timestamps. PID reuse and missing events can make a pairing uncertain; there is currently no deployed rule calculating process runtime.

[Custom rules reference](../06-Custom-Detection-Rules-Reference/) · [Windows process and system events](../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/)
