# Event 4776 — NTLM credential validation

*Part of the [Logon & Authentication lab](../README.md). See also the [Windows event analysis](../../../Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events/Event-4776_Credential-Validation/README.md).*

## What it means

The validating host records the outcome. 0x0 is success. Verify the actual session on the destination.

## Wazuh mapping

| Windows log | Wazuh rule ID | Level | Verdict |
|---|---|---|---|
| Security | 100144 / 60104 | 3 / 5 | Live success and failure |

[Deployed custom XML](../../06-Custom-Detection-Rules-Reference/Rule-100144-NTLM-Credential-Validation-Success.md)

## Generate the event

Authenticate using a known NTLM-backed lab service and a valid test account.

## Check Windows Security

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4776} -MaxEvents 10 |
    Select-Object TimeCreated, Id, RecordId, MachineName, Message
```

## Find the event in Wazuh

Set the test time range in **Threat Hunting → Events** and run:

```text
data.win.system.eventID: "4776"
```

![Event 4776 in Threat Hunting](images/Screenshot_1.png)

*Event 4776 in Threat Hunting*

![Event 4776 document details, capture 1](images/Screenshot_2.png)

*Event 4776 document details, capture 1*

![Event 4776 document details, capture 2](images/Screenshot_3.png)

*Event 4776 document details, capture 2*

![Event 4776 document details, capture 3](images/Screenshot_4.png)

*Event 4776 document details, capture 3*

The screenshot shows the success rule and 0x0 validation. Failed validations were separately observed under 60104. The source workstation field does not identify the destination service.

## Interview answer

> The validating host records the outcome. 0x0 is success. Verify the actual session on the destination.
