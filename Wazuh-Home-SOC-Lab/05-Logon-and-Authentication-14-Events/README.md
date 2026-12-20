# Logon & Authentication — 14 Windows Events Mapped to Wazuh

The lab pairs Windows Security records with Wazuh Threat Hunting alerts. Rule IDs come from the captured evidence. Mapping an event does not prove that an individual occurrence was malicious.

## Lab setup

Wazuh 4.14.5 runs in Docker on Kali Linux. The current DC is Windows Server 2022, WIN-SOCLAB, and Wazuh agent 002. Historical screenshots can show the previous agent or IP assignment.

## Event guides

| Event | Meaning | Guide |
|---|---|---|
| 4624 | Successful logon | [Event 4624](Event-4624-logon-success/) |
| 4625 | Failed logon | [Event 4625](Event-4625-logon-failure/) |
| 4634 | Logoff (session ended) | [Event 4634](Event-4634-session-ended/) |
| 4647 | User-initiated logoff | [Event 4647](Event-4647-user-initiated-logoff/) |
| 4648 | Explicit credential use | [Event 4648](Event-4648-explicit-credentials/) |
| 4672 | Special privileges assigned | [Event 4672](Event-4672-special-privileges/) |
| 4768 | Kerberos TGT requested | [Event 4768](Event-4768-tgt-requested/) |
| 4769 | Kerberos service ticket requested | [Event 4769](Event-4769-service-ticket-requested/) |
| 4771 | Kerberos pre-authentication failed | [Event 4771](Event-4771-preauth-failed/) |
| 4776 | NTLM credential validation | [Event 4776](Event-4776-credential-validation/) |
| 4778 | Session reconnected | [Event 4778](Event-4778-session-reconnected/) |
| 4779 | Session disconnected | [Event 4779](Event-4779-session-disconnected/) |
| 4800 | Workstation locked | [Event 4800](Event-4800-workstation-locked/) |
| 4801 | Workstation unlocked | [Event 4801](Event-4801-workstation-unlocked/) |

## Coverage summary

| Event | Meaning | Rule ID | Level | Verdict |
|---|---|---|---|---|
| 4624 | Successful logon | 60106 / 60118 / 100113 / 100114 / 100115 / 100145 | 3 / 3 / 10 / 5 / 12 / 12 | Observed across lab runs |
| 4625 | Failed logon | 60122 / 100116 / 100148 | 5 / 8 / 11 | 100148 replay-verified |
| 4634 | Logoff (session ended) | 60137 / 67023 | 3 / 3 | Live alert |
| 4647 | User-initiated logoff | 60137 | 3 | Live alert |
| 4648 | Explicit credential use | 100143 | 3 | Live alert |
| 4672 | Special privileges assigned | 67028 | 3 | Live alert |
| 4768 | Kerberos TGT requested | 100117 | 3 | Live alert |
| 4769 | Kerberos service ticket requested | 60106 / 100102 / 100132 | 3 / 12 / 13 | 100132 needs tuning |
| 4771 | Kerberos pre-authentication failed | 60104 | 5 | Live alert |
| 4776 | NTLM credential validation | 100144 / 60104 | 3 / 5 | Live success and failure |
| 4778 | Session reconnected | 60108 | 3 | Live alert |
| 4779 | Session disconnected | 60108 | 3 | Live alert |
| 4800 | Workstation locked | 100146 | 3 | Live after gap fixed |
| 4801 | Workstation unlocked | 100147 | 3 | Live after gap fixed |

Rule 100148 is replay-verified. Rule 100132 is still active and needs a verified delegation-positive test before tuning. Windows was already generating 4800 and 4801 when the level-0 manager match kept them out of Threat Hunting. Both custom rules later appeared in live alerts.

## Triage and audit settings

- Types 2, 3 and 10 distinguish console, network and Remote Desktop logons. Type 9 creates an outbound NewCredentials identity. Review the account and source before escalating.
- The manager evaluates off-hours against its UTC clock. 5 PM–8 AM UTC corresponds to 10 PM–1 PM PKT.
- 100113 identifies the built-in Administrator via the SID suffix -500. For other sensitive logons, correlate 4672 with 4624 using the same host and logon ID.
- 4771 depends on Kerberos Authentication Service auditing. 4778, 4779, 4800 and 4801 belong to Other Logon/Logoff Events auditing.
- Assign ATT&CK techniques to behavior supported by a pattern and corroborating telemetry. A single failure, successful NTLM validation or normal service-ticket request does not establish password guessing, credential misuse or delegation abuse.

## Revision material

- [Recall and mapping sheet](phase-2-sheet.pdf)
- [Quick mapping worksheet](phase-2-mapping.pdf)
- [Editable Markdown](phase-2-sheet.md)
- [Detection commands](Detection-Commands.md)
- [Deployed Phase 2 rules](../06-Custom-Detection-Rules-Reference/Phase-2-Authentication-Rules.md)
