# Kerberos Attacks and Defense Master Series

*Part of the [Core Detection Labs](../README.md) — an advanced purple-team curriculum dissecting Kerberos authentication protocol internals (RFC 4120, RFC 4757), credential harvesting, lateral movement, and SIEM detection engineering.*

---

## Overview

Active Directory enterprise environments rely on **Kerberos** as their default authentication protocol. While robust when properly configured, architectural design choices, legacy compatibility flags, and misconfigurations create attack surfaces across the entire intrusion lifecycle.

This master series documents the complete theory, red-team exploitation mechanics, blue-team Windows Event Log analysis, and custom **Wazuh 4.14.5** detection rules across five core techniques.

---

## Master Lab Index

```text
02-Kerberos-Attacks-and-Defense-Labs/
├── 08-Kerberos-Authentication-and-AS-REP-Roasting/     # MITRE T1558.004 — Pre-Auth Bypass & AS-REP Extraction
├── 09-Kerberos-Service-Ticket-and-Kerberoasting/       # MITRE T1558.003 — SPN Harvesting & TGS RC4 Cryptanalysis
├── 10-Kerberos-Pre-Auth-Password-Spraying/             # MITRE T1110.003 — Event 4771 Status 0x18 Telemetry
├── 11-Classic-Pass-the-Hash-NTLM/                      # MITRE T1550.002 — DRSUAPI Extraction & NtLmSsp Lateral Movement
├── 12-Overpass-the-Hash-Pass-the-Key/                  # MITRE T1550.002 — RFC 4757 RC4 Downgrade (0x17) & Masquerade
├── 13-Golden-Ticket-TGT-Forgery-and-DCSync/            # MITRE T1558.001 & T1003.006 — TGT Forgery & Directory Replication
├── 14-Silver-Ticket-TGS-Forgery-and-SPN-Stealth/        # MITRE T1558.002 & T1021.002 — Offline TGS Forgery & SCM Service Exec
├── 15-LSASS-Ticket-Stealing-and-Memory-Dumping/         # MITRE T1003.001 & T1558 — ProcessAccess Handle Telemetry & Tuning
├── 16-Unconstrained-Delegation-and-PrinterBug/        # MITRE T1558 — Coerced DC TGT Theft & Rules 100130/100131
├── 17-Constrained-Delegation-S4U2Self-and-S4U2Proxy/  # MITRE T1134.001 — S4U Impersonation & Rules 100133–100135
├── 18-AD-Enumeration-and-LDAP-Recon/                  # MITRE T1087.002 — LDAP Recon, PowerView & Rules 100136–100139
├── 19-RBCD-Attack-and-Detection/                      # MITRE T1136.002 / T1098 — RBCD Exploitation & Rule 100140
└── 20-AD-ACL-Abuse-and-Detection/                     # MITRE T1222.001 / T1098 — Silent ACL (nTSecurityDescriptor) Backdoor & Rule 100142
```

| # | Lab | Attack Vector | Key Telemetry Signature | Primary SIEM Rule | MITRE ATT&CK |
|---|---|---|---|---|---|
| **08** | [AS-REP Roasting](08-Kerberos-Authentication-and-AS-REP-Roasting/) | Zero-credential ticket request for accounts with `DONT_REQ_PREAUTH` enabled | Event 4768 (`PreAuthType: 0`) followed by offline ticket hash cracking | Rule 100117 | **T1558.004** |
| **09** | [Kerberoasting](09-Kerberos-Service-Ticket-and-Kerberoasting/) | Requesting TGS service tickets for accounts with static Service Principal Names (SPNs) | Event 4769 (`TicketEncryptionType: 0x17` RC4) | Rule 100102 (Level 12) | **T1558.003** |
| **10** | [Kerberos Password Spray](10-Kerberos-Pre-Auth-Password-Spraying/) | Testing single passwords against multiple accounts via Kerberos pre-authentication | Event 4771 (`Status: 0x18` `KDC_ERR_PREAUTH_FAILED`) | Rule 60104 / 100117 | **T1110.003** |
| **11** | [Classic Pass-the-Hash](11-Classic-Pass-the-Hash-NTLM/) | Lateral movement using stolen NTLM hash directly over SMB Port 445 without cleartext password | Event 4624 (`LogonType: 3`, `NtLmSsp`, `NTLM V2`) | Rule 100115 (Level 12) | **T1550.002** |
| **12** | [Overpass-the-Hash](12-Overpass-the-Hash-Pass-the-Key/) | Converting stolen NTLM hash into genuine Kerberos TGT via RFC 4757 RC4-HMAC key derivation | Event 4768 (`TicketEncryptionType: 0x17` Downgrade) + Event 4624 (`Kerberos`) | Rule 100117 / 100115 | **T1550.002** |
| **13** | [Golden Ticket & DCSync](13-Golden-Ticket-TGT-Forgery-and-DCSync/) | Directory replication abuse (DCSync) to harvest `krbtgt` master keys, offline TGT forgery, and injected administrative logon | Event 4662 (AccessMask `0x100`, Replication GUIDs) + Event 4769 (TGS with missing 4768) + Event 4672 (Administrative Privilege Assignment) | Rules 100123 (Level 13), 100124 (Level 11), 100125 (Level 12) | **T1558.001** / **T1003.006** |
| **14** | [Silver Ticket & SPN Stealth](14-Silver-Ticket-TGS-Forgery-and-SPN-Stealth/) | Direct TGS ticket forgery targeting service SPNs/machines (0 DC KDC traffic) + PsExec lateral movement | Sysmon Event 1 (`PSEXESVC.exe`, Parent `services.exe`) + Event 7045 + Event 4672 | Rule 100126 (Level 12) / 100104 | **T1558.002** / **T1021.002** |
| **15** | [LSASS Ticket Stealing & Memory Dumping](15-LSASS-Ticket-Stealing-and-Memory-Dumping/) | Endpoint process handle abuse (`OpenProcess`) targeting in-memory Kerberos tickets (`lsass.exe`) | Sysmon Event 10 (`TargetImage: lsass.exe`) + Rule 100127 noise suppression filter | Rules 100103, 100127, 100128, 100129 | **T1003.001** / **T1558** |
| **16** | [Unconstrained Delegation & PrinterBug](16-Unconstrained-Delegation-and-PrinterBug/) | Coercing DC machine account (`WIN-SOCLAB$`) to authenticate to a delegated host (`FAKE-SRV$`), capturing DC TGT & DCSync | Event 4742 (`%%2093`) + Event 4624 (`WIN-SOCLAB$` non-DC IP) + Event 4662 | Rules 100130, 100131, 100123 | **T1558** |
| **17** | [Constrained Delegation (`S4U2Self` / `S4U2Proxy`)](17-Constrained-Delegation-S4U2Self-and-S4U2Proxy/) | Abusing `msDS-AllowedToDelegateTo` + `TrustedToAuthForDelegation` via `impacket-getST` to impersonate `Administrator` | Event 4769 (`svc-deleg`) + Event 4738/5136 + Event 7045 (`smbexec`) | Rules 100133, 100134, 100135 | **T1134.001** / **T1550.003** |
| **18** | [AD Enumeration & LDAP Recon](18-AD-Enumeration-and-LDAP-Recon/) | Low-priv AD recon via `ldapsearch`, `netexec`, `bloodhound-python`, `dsquery`, and `PowerView` | Event 1644 (LDAP) + Sysmon 1 (`net`/`nltest`/`dsquery`) + Event 4104 (`PowerView`) | Rules 100136, 100137, 100138, 100139 | **T1087.002** / **T1069.002** |
| **19** | [RBCD Attack & Detection](19-RBCD-Attack-and-Detection/) | Creating rogue machine account (`EVIL-PC$`), modifying `msDS-AllowedToActOnBehalfOfOtherIdentity`, and forging `Administrator` TGS via `S4U2Proxy` | Event 4741 (`EVIL-PC$` created) + Event 4768/4769 + Event 4662 (DCSync) | Rule 100140 (Level 10) + 100102/100123 | **T1136.002** / **T1098** / **T1558** |
| **20** | [AD ACL Abuse (`nTSecurityDescriptor`) & Detection](20-AD-ACL-Abuse-and-Detection/) | Silent persistence backdoor granting `GenericAll` (`GA`) via `dsacls` without modifying group membership, plus AD Audit SACL & Wazuh shadowing fix (`60229`) | Event 5136 (`nTSecurityDescriptor`) + Event 4720/4727/4737 | Rule 100142 (Level 12) + 100109/100115 | **T1222.001** / **T1098** |

---

## The Key Blue Team Telemetry Triad

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│                             KERBEROS TELEMETRY TRIAD                             │
├──────────────────────┬────────────────────────┬──────────────────────────────────┤
│ Event ID             │ Protocol Stage         │ Primary Detection Angle          │
├──────────────────────┼────────────────────────┼──────────────────────────────────┤
│ Event ID 4768        │ TGT Request (AS-REQ)   │ PreAuthType: 0 (AS-REP Roast)    │
│                      │                        │ EncryptionType: 0x17 (Overpass)  │
├──────────────────────┼────────────────────────┼──────────────────────────────────┤
│ Event ID 4769        │ TGS Request (TGS-REQ)  │ EncryptionType: 0x17 (Kerberoast)│
│                      │                        │ High volume anomalous requests   │
├──────────────────────┼────────────────────────┼──────────────────────────────────┤
│ Event ID 4771        │ Pre-Auth Failure       │ Status: 0x18 (Password Spray)    │
│                      │                        │ Status: 0x25 (Clock Skew)        │
└──────────────────────┴────────────────────────┴──────────────────────────────────┘
```
