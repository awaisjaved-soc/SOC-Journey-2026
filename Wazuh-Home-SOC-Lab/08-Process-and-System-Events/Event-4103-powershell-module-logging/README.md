# Event 4103 — PowerShell Module Logging

*Part of the [Process & System Events lab](../README.md). See the [Windows-side analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4103_PowerShell-Module-Logging/).*

## What it means

Event 4103 records PowerShell module and pipeline activity, including command invocation and parameter binding when available. It is useful investigation context, but a cmdlet appearing in a record is not automatically malicious. The Windows PowerShell 5.1 event is written to `Microsoft-Windows-PowerShell/Operational`.

| Event | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| 4103 | [100162](../../06-Custom-Detection-Rules-Reference/Rule-100162-PowerShell-Module-Activity.md) | 3 | Live observed; record 2521 appears below. |
| 4103 | [100163](../../06-Custom-Detection-Rules-Reference/Rule-100163-Defender-Module-Activity.md) | 9 | Replay-tested with synthetic data; live alert not verified. |

## 1. Enable and verify module logging

In the lab, module logging was enabled through registry policy and `*` selected all modules. Group Policy can overwrite a local setting, so verify the effective configuration after refresh.

```powershell
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -Force
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -Name 'EnableModuleLogging' -Value 1
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' -Force
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' -Name '*' -Value '*'
gpupdate /force
```

![Module logging configuration](images/Screenshot_1.png)
![Wildcard module configuration and policy refresh](images/Screenshot_2.png)

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'
```

![Verification of logging policy](images/Screenshot_3.png)

## 2. Generate module activity

Open a new Windows PowerShell session and run ordinary commands:

```powershell
Get-ChildItem C:\
Get-Process
Get-Service
```

![Get-ChildItem test](images/Screenshot_4.png)
![Get-Process test](images/Screenshot_5.png)
![Get-Service test](images/Screenshot_6.png)

Additional module commands used in the lab:

```powershell
Get-LocalUser
Get-NetIPAddress
Get-ScheduledTask
Get-WmiObject -Class Win32_OperatingSystem
```

![Additional commands and their output](images/Screenshot_7.png)

## 3. Find the Windows event and Wazuh alert

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103} -MaxEvents 5 |
    Select-Object TimeCreated, Id, RecordId, Message | Format-List
```

Search in Wazuh Threat Hunting:

```text
rule.id: "100162"
```

![Wazuh module activity alerts](images/Screenshot_8.png)
![Alert context and pipeline details](images/Screenshot_9.png)
![Windows event message and decoded data](images/Screenshot_10.png)
![Rule 100162 and record 2521](images/Screenshot_11.png)
![A separate 4103 record showing Set-StrictMode](images/Screenshot_12.png)
![Separate event record context](images/Screenshot_13.png)
![Module activity context](images/Screenshot_14.png)

## Analyst notes

- Check host, account, PowerShell host application, payload and parameter values before assigning a verdict.
- The Get-TimeZone record shown above is a separate event, not proof that the Get-Service test caused it.
- All-module logging can be high-volume and may contain sensitive parameter values. Restrict access and tune retention.
- 4103 describes module and pipeline activity; [4104](../Event-4104-powershell-script-block-logging/) provides script-block text where logged. Neither provides complete coverage by itself.
