# Phase 2 — Logon & Authentication

## Part A — Recall

Explain what each record proves, what it leaves open, and which field you would check next.

- **4624 — Successful logon.** Check account, source and type. Type 3 is network and Type 10 is remote interactive.
- **4625 — Failed logon.** Review status and substatus. Repeated bad-password failures support a guessing hypothesis.
- **4634 — Logoff (session ended).** Pair with 4624 using the same computer and logon ID. A network session can end almost immediately.
- **4647 — User-initiated logoff.** The account requested sign-out. A matching 4634 records the session ending.
- **4648 — Explicit credential use.** Explicit credentials were used in an attempt. Check the process and resulting logon separately.
- **4672 — Special privileges assigned.** Match its Subject Logon ID to the Target Logon ID of 4624 on the same host. SYSTEM and expected administrators are common.
- **4768 — Kerberos TGT requested.** Inspect account, source and result of the initial ticket request.
- **4769 — Kerberos service ticket requested.** Check service and source. An RC4 ticket or an Administrator name match is a lead. Delegation needs supporting evidence.
- **4771 — Kerberos pre-authentication failed.** Use the failure code and patterns by source and account.
- **4776 — NTLM credential validation.** The validating host records the outcome. 0x0 is success. Verify the actual session on the destination.
- **4778 — Session reconnected.** An existing session reconnected. Client address, session name and logon ID help establish context.
- **4779 — Session disconnected.** A disconnect can leave a session running. Check for a subsequent reconnect or sign-out.
- **4800 — Workstation locked.** Routine lock telemetry. Match host, logon ID and session ID to correlate an unlock.
- **4801 — Workstation unlocked.** An existing session unlocked. Compare the same host, logon ID and session ID with 4800.

## Part B — Wazuh mapping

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

Rule IDs and levels are listed in corresponding order. Historical and current observations are included. Rule 100148 passed replay; the worksheet does not claim a fresh live burst. Rule 100132 emitted on a benign RDP-adjacent request and still needs tuning.
