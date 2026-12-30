# Event 4104 — PowerShell Script Block Logging

*Part of the [Process & System Events lab](../README.md). See the [Windows-side analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4104_PowerShell-Script-Block-Logging/).*

## What it means

Event 4104 records PowerShell script-block text when script block logging is enabled. It can reveal the script processed by PowerShell, including decoded text in some encoded-command cases. Large script blocks may span multiple records. Script text alone does not prove every statement succeeded.

| Windows log | Wazuh observation | Level | Evidence |
|---|---|---:|---|
| Microsoft-Windows-PowerShell/Operational | Rule 91815 — PowerShell process discovery | 4 | Live alert with `Get-Process`, record 2731, shown below. |

## 1. Enable and verify script block logging

The lab used the registry-backed policy below. Check the effective setting after Group Policy refresh; a domain GPO can overwrite a local setting.

```powershell
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -Value 1
gpupdate /force
```

![Enabling script block logging](images/1.png)

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
```

![Checking the logging setting](images/Screenshot_1.png)

## 2. Generate script-block events

Open a new Windows PowerShell window and run the lab's harmless test:

```powershell
Write-Host "This is a test for Event 4104"
Get-Process | Select-Object -First 3
```

![PowerShell test and process output](images/Screenshot_2.png)

The lab also tested an encoded form of `Get-Process` and a short multi-line script:

```powershell
powershell -enc ZwBlAHQALQBwAHIAbwBjAGUAcwBzAA==
```

![Encoded Get-Process test](images/Screenshot_7.png)

```powershell
$a = 'Hello'
$b = 'SOC'
Write-Host "$a $b - Event 4104 Test"
Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object -First 5
```

![Multi-line script test](images/Screenshot_8.png)

## 3. Find the event and Wazuh alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 5 |
    Select-Object TimeCreated, Id, RecordId, Message | Format-List
```

```text
data.win.system.eventID: "4104"
```

![Wazuh PowerShell event search](images/Screenshot_3.png)
![Observed process-discovery and other PowerShell alerts](images/Screenshot_4.png)
![Decoded script block fields](images/Screenshot_5.png)
![Record 2731: test script and process-discovery description](images/Screenshot_6.png)
![Additional PowerShell event search](images/Screenshot_9.png)

The results also contain 4103 events. They are separate records and should not be counted as script-block events without checking `eventID`.

## Analyst notes

- Review script text, account, host, script-block ID and related process telemetry. Commands such as `Get-Process` are routine in administration and a detection match alone does not prove an attack.
- If the message is split, correlate the script-block ID and message sequence to reconstruct available parts.
- Logging can record sensitive content. Protect access and retain logs according to the environment's needs.
- Compare with [4103](../Event-4103-powershell-module-logging/) for module and pipeline context and 4688 for process creation.
