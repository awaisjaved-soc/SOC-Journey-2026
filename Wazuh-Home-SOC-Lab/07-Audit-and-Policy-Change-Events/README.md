# Audit & Policy Change Events — Wazuh Home SOC Lab

Windows Server 2022 domain controller and Wazuh 4.14.5. This section separates Windows event evidence from Wazuh alert evidence and records pending tests explicitly. See [Windows Audit & Log Tampering](../../Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering/).

| Event | Meaning | Wazuh rule | Evidence |
|---|---|---|---|
| [1100](Event-1100-event-log-service-stopped/) | Event Log Service Stopped | — | Not generated; Windows protects the service. No live Wazuh alert claimed. |
| [1102](Event-1102-audit-log-cleared/) | Security Audit Log Cleared | 100108 | Live observed: rule 100108, level 12. |
| [4704](Event-4704-user-right-assigned/) | User Right Assigned | 100154 | Live observed: rule 100154, level 8; DC record 46463. |
| [4705](Event-4705-user-right-removed/) | User Right Removed | 100155 | Live observed: rule 100155, level 8; DC record 46464. |
| [4706](Event-4706-new-domain-trust/) | New Domain Trust Created | — | Pending: a second domain and an authorized trust are needed. |
| [4707](Event-4707-domain-trust-removed/) | Domain Trust Removed | — | Pending: requires an existing test trust. |
| [4713](Event-4713-kerberos-policy-changed/) | Kerberos Policy Changed | 100150 | Live observed: rule 100150, level 8; DC records 46465 and 46466. |
| [4717](Event-4717-logon-right-granted/) | Logon Right Granted | 100151 | Live observed: rule 100151, level 8; DC record 46461. |
| [4718](Event-4718-logon-right-removed/) | Logon Right Removed | 100152 | Live observed: rule 100152, level 8; DC record 46462. |
| [4719](Event-4719-audit-policy-changed/) | System Audit Policy Changed | 100149 / 100153 | Live observed: custom rules 100149 and 100153, level 8. |
| [4739](Event-4739-domain-policy-changed/) | Domain Policy Changed | 100156 | Live observed: rule 100156, level 8; DC records 46501 and 46502. |
| [4906](Event-4906-crash-on-audit-fail-changed/) | CrashOnAuditFail Changed | 100157 | Live observed: rule 100157, level 8; record 46513 and later 46515. |
| [4907](Event-4907-object-auditing-settings-changed/) | Object Auditing Settings Changed | 60112 | Live observed: built-in rule 60112, level 8; DC record 46514. |

Policy changes can be authorized maintenance. Review the affected setting, actor, host and time before assigning a verdict. Rule 60112 is built in; the other listed custom rules are documented in the [custom rules reference](../06-Custom-Detection-Rules-Reference/).
