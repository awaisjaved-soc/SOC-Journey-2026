# Event 4688 — A New Process Was Created

*Part of the [Process & System Events lab](../README.md). See also [Windows Event 4688 analysis](../../../Windows%20Event%20Logs%20analysis/Process-and-System-Events/Event-4688_New-Process-Created/).*

## What it means

Windows Security event 4688 records a process start. The process path, parent, account, PID, token and integrity label help establish what ran and under which context. Command-line arguments require a separate policy setting. Ordinary process starts are common; review context before treating one as suspicious.

| Windows log | Wazuh rule | Level | Evidence |
|---|---:|---:|---|
| Security | 67027 | 3 | Built-in process creation alert observed. |
| Security | [100158](../../06-Custom-Detection-Rules-Reference/Rule-100158-Named-Process-Start.md) | 10 | Three live name-matching alerts; the test used renamed benign `cmd.exe` copies, not the real tools. |
| Security | [100159](../../06-Custom-Detection-Rules-Reference/Rule-100159-Encoded-PowerShell.md) | 8 | Live encoded PowerShell alert; DC record 46907. |

## 1. Configure process creation auditing

The capture shows the initial local audit and command-line settings, followed by a policy refresh. A later audit event showed that a refresh removed a locally enabled audit setting, so check the effective GPO and verify the actual result after refresh; do not infer success solely from the command output.

```powershell
auditpol /get /subcategory:"Process Creation"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled
```

Enable **Audit Process Creation → Success** in the winning GPO, and enable **Include command line in process creation events** when appropriate. The registry value `0x1` enables command-line inclusion; it does not enable process creation auditing by itself.

![Initial auditing and command-line configuration](images/Screenshot_1.png)

## 2. Generate normal process starts

```powershell
Start-Process notepad.exe
Start-Process calc.exe
Start-Process cmd.exe
```

![Starting ordinary lab processes](images/Screenshot_2.png)

In **Threat Hunting → Events**, search:

```text
data.win.system.eventID: "4688"
```

![Built-in rule 67027 shows multiple process creation alerts](images/a.png)

![Calculator process path, PID, parent and account](images/Screenshot_3.png)
![Security event and token fields](images/Screenshot_4.png)
![Calculator process and Type 1 token](images/Screenshot_5.png)
![Process creation details](images/Screenshot_6.png)
![Parent and command line details](images/Screenshot_7.png)
![Separate process event details](images/Screenshot_8.png)

## 3. Compare UAC token types

Type 1 (`%%1936`) is a full/default token, Type 2 (`%%1937`) an elevated token, and Type 3 (`%%1938`) a limited token. The mandatory integrity label is a separate field: compare it with the token and account instead of assuming every Type 2 is High integrity.

![Opening Notepad from the Windows session](images/Screenshot_9.png)
![Alex's process and medium integrity](images/Screenshot_10.png)
![Alex's account and Type 3 token](images/Screenshot_11.png)
![Limited-token process details](images/Screenshot_12.png)
![Notepad with a limited token](images/Screenshot_13.png)
![UAC prompt for Notepad](images/Screenshot_14.png)
![Notepad event with an elevated token](images/Screenshot_15.png)

## 4. Encoded PowerShell — rule 100159

This harmless lab command prints a test string. Encoding alone does not prove malicious activity.

```powershell
$payload = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'SOC-LAB-4688-TEST'"))
powershell.exe -NoProfile -EncodedCommand $payload
```

![Harmless encoded command and its output](images/Screenshot_21.png)

```text
rule.id: "100159"
```

![Rule 100159 in Threat Hunting](images/Screenshot_16.png)
![Encoded PowerShell document fields](images/Screenshot_17.png)
![Record 46907 and raw token value](images/Screenshot_18.png)
![Process name and integrity label](images/Screenshot_19.png)
![Creator process and command line](images/Screenshot_20.png)

## 5. Named-process detection — rule 100158

The name-based test used renamed copies of a benign executable. The three resulting live alerts show that the collection and rule pipeline matched those names; they do not demonstrate execution or behavior of the actual security tools. The rule can also match unrelated filenames ending in the configured names and can miss renamed tools.

The following commands were run by the lab owner in the isolated lab. They copy the Windows command interpreter under the three names that the rule recognizes, then launch each copy and exit. These are name-matching test samples, not the actual tools:

```powershell
copy C:\Windows\System32\cmd.exe C:\Windows\Temp\mimikatz.exe
copy C:\Windows\System32\cmd.exe C:\Windows\Temp\rubeus.exe
copy C:\Windows\System32\cmd.exe C:\Windows\Temp\sharphound.exe

C:\Windows\Temp\mimikatz.exe /c exit
C:\Windows\Temp\rubeus.exe /c exit
C:\Windows\Temp\sharphound.exe /c exit
```

![Lab owner creates and runs benign name-matching test samples](images/Screenshot_22.png)

```text
rule.id: "100158"
```

![Three named-process alerts for the user-performed test](images/Screenshot_23.png)

## Analyst notes

- Check creator and target separately; the target account can be absent in a 4688 event.
- `%%1936`, `%%1937`, and `%%1938` are raw token identifiers, not verdicts.
- Encoded PowerShell has legitimate uses. Inspect the decoded content and the parent, user and host context.
- Rule 100158 checks names, not executable contents or behavior.
- An exit event is separate; see [4689](../Event-4689-process-exited/).
