# Event 4713 — Kerberos Policy Changed

*Part of the [Audit and Policy Change lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/Event-4713_Kerberos-Policy-Changed/README.md).*

## What it means

KerMaxT and KerProxy values are 100-nanosecond intervals, reported as new value (old value). Verify effective policy and planned changes.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Evidence |
|---|---|---|---|
| Security | 100150 | 8 | Live observed: rule 100150, level 8; DC records 46465 and 46466. |

## Lab setup and generation

On the DC, apply a small test change to the Kerberos user-ticket lifetime, then restore the intended policy. Authentication Policy Change success auditing must be effective. The captured `secedit` test also produced a KerLogoff field; it should not be interpreted without reviewing the complete event. Group Policy can override local settings.

### DC configuration and test captures

![Lab evidence from source 4713/a.png.](images/4713-a.png)

*Lab evidence from source 4713/a.png.*

![Lab evidence from source 4713/Screenshot_6.png.](images/4713-Screenshot_6.png)

*Lab evidence from source 4713/Screenshot_6.png.*

![Lab evidence from source 4713/Screenshot_7.png.](images/4713-Screenshot_7.png)

*Lab evidence from source 4713/Screenshot_7.png.*

![Lab evidence from source 4713/Screenshot_8.png.](images/4713-Screenshot_8.png)

*Lab evidence from source 4713/Screenshot_8.png.*

![Kerberos policy setting or related Wazuh alert captured alongside the audit-policy test.](images/4719-Screenshot_8.png)

*Kerberos policy setting or related Wazuh alert captured alongside the audit-policy test.*

## Check Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4713} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message | Format-List
```

![Lab evidence from source 4713/Screenshot_12.png.](images/4713-Screenshot_12.png)

*Lab evidence from source 4713/Screenshot_12.png.*

![Lab evidence from source 4713/Screenshot_13.png.](images/4713-Screenshot_13.png)

*Lab evidence from source 4713/Screenshot_13.png.*

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events**:

```text
data.win.system.eventID: "4713"
```

## Wazuh alert evidence

![Lab evidence from source 4713/1.png.](images/4713-1.png)

*Lab evidence from source 4713/1.png.*

![Lab evidence from source 4713/Screenshot_1.png.](images/4713-Screenshot_1.png)

*Lab evidence from source 4713/Screenshot_1.png.*

![Lab evidence from source 4713/Screenshot_2.png.](images/4713-Screenshot_2.png)

*Lab evidence from source 4713/Screenshot_2.png.*

![Lab evidence from source 4713/Screenshot_3.png.](images/4713-Screenshot_3.png)

*Lab evidence from source 4713/Screenshot_3.png.*

![Lab evidence from source 4719/Screenshot_7.png.](images/4719-Screenshot_7.png)

*Lab evidence from source 4719/Screenshot_7.png.*

![Kerberos policy setting or related Wazuh alert captured alongside the audit-policy test.](images/4719-Screenshot_10.png)

*Kerberos policy setting or related Wazuh alert captured alongside the audit-policy test.*

![Lab evidence from source 4719/Screenshot_11.png.](images/4719-Screenshot_11.png)

*Lab evidence from source 4719/Screenshot_11.png.*

## SOC analyst note

Review the actor, host, affected setting, test time and change authorization before assigning a verdict. A policy event alone does not establish malicious intent.
