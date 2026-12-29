<div align="center">
  
<img width="1280" height="640" alt="github-profile-banner (1)" src="https://github.com/user-attachments/assets/3b4c5dbe-103d-4751-83c2-3b5b2b1e6823" />



# 🛡️ Muhammad Awais Javed


### Aspiring SOC Analyst (L1 / L2) · Blue Team · Detection & Investigation

*Hands-on labs. Real event logs. Documented investigations.*

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/muhammad-awais-javed-287bb43b9)
[![TryHackMe](https://img.shields.io/badge/TryHackMe-awaisjaved7141-212C42?style=for-the-badge&logo=tryhackme&logoColor=white)](https://tryhackme.com/p/awaisjaved7141)
[![GitHub](https://img.shields.io/badge/GitHub-awaisjaved--soc-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/awaisjaved-soc)

![Focus](https://img.shields.io/badge/Focus-Blue%20Team-1f6feb?style=flat-square)
![Lab](https://img.shields.io/badge/Lab-Windows%20Server%202022%20AD-0078D4?style=flat-square&logo=windows&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh%204.14.5-1f6feb?style=flat-square)
![Custom Rules](https://img.shields.io/badge/Custom%20Wazuh%20Rules-52-blueviolet?style=flat-square)
![Core Labs](https://img.shields.io/badge/Core%20SOC%20Labs-20-0969da?style=flat-square)
![Event IDs](https://img.shields.io/badge/Event%20IDs%20Analysed-95%2B-success?style=flat-square)
![Status](https://img.shields.io/badge/Status-Open%20to%20SOC%20Roles-brightgreen?style=flat-square)

</div>

---

## 👋 About Me

I'm a self-taught cybersecurity student from Pakistan, building a career as a **SOC Analyst**. I learn by doing: every topic in this repository comes from a lab I built, an attack or activity I generated, and the logs and packets I investigated afterwards.

I'm not just reading about detections. I'm **generating the events, finding them in the logs, and writing down what an analyst should look for.**

- 🎯 **Goal:** SOC Analyst L1 / L2 (Blue Team)
- 🧪 **Method:** Build a lab → generate activity → investigate → document
- 📚 **Learning path:** Event Logs ✅ → SIEM (Wazuh ✅ · Splunk next) → TryHackMe SOC path → Detection engineering
- 🤝 **Open to:** SOC internships and junior Blue Team roles

---

## 📂 Projects

> 👉 **Click any project name to open its folder.**

| # | Project | What it covers | Key skills |
|---|---------|----------------|------------|
| 1 | ### [🏠 Wazuh Home SOC Lab](./Wazuh-Home-SOC-Lab) | Full working SIEM (Wazuh 4.14.5 on Docker + Windows Server 2022 DC) — **20 Core Detection Labs** (AD, Kerberos & ACL Abuse), **27 Account Management Events**, a custom rule reference, Audit Policy setup, and lab screenshots | SIEM deployment, detection engineering, custom XML rules, FP tuning, alert triage, MITRE ATT&CK |
| 2 | ### [🪟 Windows Event Logs Analysis](./Windows%20Event%20Logs%20analysis) | **95+ Windows Security & Sysmon Event IDs** across 8 categories, each with a lab, detection logic, and SOC response guidance | Event log analysis, threat detection, Sysmon, Active Directory |
| 3 | ### [🌐 Common Ports & Protocols](./Common-port-and-protocols) | Practical Wireshark and lab analysis of 12 core protocols a SOC analyst investigates every day | Packet analysis, Wireshark, Nmap, network forensics |
| 4 | ### [📊 Web App Security Dashboard](./Web-App-Security-Dashboard) | CX Arena SOC Dashboard (`v3.18`, 15 tabs + Electron desktop app) with MPIN/2FA, custom browser rules, and live Telegram/Discord alerting | Log investigation, brute-force detection, timeline & risk analysis |
| 5 | ### [🔀 TCP & UDP Explained](./tcp%20and%20udp%20explained) | Fundamentals of TCP and UDP behaviour, handshakes, and traffic differences | Networking fundamentals |

---

## 🪟 Project 1: Windows Event Logs Analysis

Systematic, hands-on analysis of Windows Security events in a **Windows Server 2022 Active Directory** lab (VirtualBox). Each event includes the lab used to generate it, what it means, and how a SOC analyst should respond.

| Category | Folder | Highlights |
|----------|--------|------------|
| 🔐 Logon & Authentication | [Open](./Windows%20Event%20Logs%20analysis/Logon%20%26%20Authentication%20events) | 4624, 4625, 4648, 4672, 4768, 4769, 4771, 4776 |
| 👤 Account Management | [Open](./Windows%20Event%20Logs%20analysis/Account%20Management%20Events) | 4720, 4724, 4728, 4732-series, 4740, 4756, plus a privilege escalation lab |
| ⚙️ Process & System | [Open](./Windows%20Event%20Logs%20analysis/Process-and-System-Events) | 4688, 4698, 4697, 7045, 4103/4104 PowerShell, WMI persistence (5857–5861) |
| 🧹 Audit & Log Tampering | [Open](./Windows%20Event%20Logs%20analysis/Audit%20Log%20Tampering) | 1102, 1100, 4719, 4739, 4906, 4907 |
| 🔥 Network & Firewall | [Open](./Windows%20Event%20Logs%20analysis/Network-Firewall-Events) | 5156, 5157, 5152, 5154, 5158, 4946, 4947, 4948, 4954 |
| 🔑 Privilege Use | [Open](./Windows%20Event%20Logs%20analysis/Privilege%20Use%20Events) | 4673, 4674 |
| 🔍 Sysmon | [Open](./Windows%20Event%20Logs%20analysis/Sysmon-Events) | Event IDs 1, 3, 7, 10, 11, 22 |

**Lab environment:** Windows Server 2022 · Active Directory · VirtualBox · Sysmon

---

## 🌐 Project 2: Common Ports & Protocols

Each protocol was captured, analysed and documented: how it normally behaves, how it is abused, and what it looks like in a packet capture.

| Protocol | Folder |
|----------|--------|
| DNS (53/UDP) | [Open](./Common-port-and-protocols/DNS-protocol-53-UDP) |
| FTP | [Open](./Common-port-and-protocols/FTP-protocol) |
| HTTP (80/TCP) | [Open](./Common-port-and-protocols/HTTP-port-80-tcp) |
| HTTPS (443/TCP) | [Open](./Common-port-and-protocols/Https-443-tcp) |
| LDAP (389/TCP) | [Open](./Common-port-and-protocols/LDAP-TCP-389) · [On Windows Server](./Common-port-and-protocols/LDAP-USING-WINDOWS-SERVER) |
| RDP (3389/TCP) | [Open](./Common-port-and-protocols/RDP-TCP-3389) |
| SMB (445/TCP) | [Open](./Common-port-and-protocols/SMB-protocol-tcp-445) |
| SMTP / Telnet (25) | [Open](./Common-port-and-protocols/SMTP-TELNET-port-25) |
| SSH / SFTP (22) | [Open](./Common-port-and-protocols/Secure-shell-SSH-SFTP-port-22) |
| DHCP | [Explained](./Common-port-and-protocols/dhcp-explained) · [Practical](./Common-port-and-protocols/dhcp-practical) |
| Kerberos (88) | [Open](./Common-port-and-protocols/kerberos-port88) |

---

## 📊 Project 3: Web App Security Dashboard

A SOC-style monitoring dashboard I built for a tournament website, so I could investigate its security and admin logs the way an analyst would, instead of reading raw database rows.

> *Not a web development project. The goal was detection and investigation: what can I see, what can I catch, and what is missing from the logs.*

**Views:** Overview · Failed Logins · Admin Actions · Timeline

| Overview | Failed Logins | Timeline |
|:---:|:---:|:---:|
| <img src="./Web-App-Security-Dashboard/screenshots/1-overview-blurred.png" width="280"> | <img src="./Web-App-Security-Dashboard/screenshots/2-failed-logins-blurred.png" width="280"> | <img src="./Web-App-Security-Dashboard/screenshots/3-timeline-blurred.png" width="280"> |

*Sensitive data is blurred.* → [**View full project**](./Web-App-Security-Dashboard)

---

## 🏠 Flagship Project: Wazuh Home SOC Lab

A complete, live home SOC: **Wazuh 4.14.5 SIEM** (Docker on Kali Linux) monitoring a **Windows Server 2022 Active Directory Domain Controller** (`WIN-SOCLAB` / `soclab.local`) with Sysmon64, PowerShell ScriptBlock logging (`4104`), and full Windows Audit Policies enabled. Every attack is simulated end-to-end, verified in Wazuh, tuned against real false positives, and documented with **519 screenshots**.

| Section | Folder | What's Inside |
|---------|--------|---------------|
| ⚙️ Installation & Setup | [00 — Wazuh SIEM Installation & Config](./Wazuh-Home-SOC-Lab/00-Wazuh-SIEM-Installation-and-Configuration/) | Full A→Z Docker deployment on Kali, certs, Windows Server 2022 Agent `4.14.5`, Kerberos config, static IPs |
| 🛡️ Core Detection Labs (20 Labs) | [01 — Core Detection Labs](./Wazuh-Home-SOC-Lab/01-Core-Detection-Labs/) | **7 Account Management & Triage Labs** (RDP, Priv Esc, Lifecycle, Brute Force, 5-Alert Chained Attack, Rogue Admin Purple Team, L1 Triage SOP) + **13 Kerberos & AD Attack/Defense Labs** (AS-REP Roasting, Kerberoasting, Password Spraying, Pass-the-Hash, Overpass-the-Hash, Golden Ticket & DCSync, Silver Ticket & PsExec, 4-Tier LSASS Memory Dumping, Unconstrained Delegation & PrinterBug, Constrained Delegation `S4U2Self`/`S4U2Proxy`, AD/LDAP Recon `1644`, RBCD, and Silent AD ACL `nTSecurityDescriptor` Abuse) |
| 👤 Account Management (27/27) | [02 — Account Management 27 Events](./Wazuh-Home-SOC-Lab/02-Account-Management-27-Events/) | All 27 Windows Account Management Event IDs (`4720`–`4781`) tested in Wazuh with rule/level verdicts and 75 screenshots |
| 🧩 Custom Rule Engineering | [03 — Custom Detection Rules](./Wazuh-Home-SOC-Lab/03-Custom-Detection-Rules/) | 5 hands-on rule-engineering & tuning labs: privileged group monitoring (`100105`), noisy rule tuning & SID `-500` rename-evasion fix (`100109`/`100110`), logon splitting (`100113`/`100114`), off-hours logons (`100115`/`100116`) |
| 📋 Audit Policy Setup | [04 — Audit Policy Setup](./Wazuh-Home-SOC-Lab/04-Audit-Policy-Setup/) | Closing fresh Windows Server 2022 logging blind spots (`4688`, `4672`, Object Access, Firewall) with idempotent `auditpol` commands |
| 🔐 Logon & Auth (14/14 mapped) | [05 — Logon & Authentication 14 Events](./Wazuh-Home-SOC-Lab/05-Logon-and-Authentication-14-Events/) | Windows Security events mapped to Wazuh with lab screenshots, rule evidence and completed revision sheets |
| 📖 Custom Rules Reference | [06 — Custom Detection Rules Reference](./Wazuh-Home-SOC-Lab/06-Custom-Detection-Rules-Reference/) | Documented custom Wazuh rules, including policy-change detections, MITRE ATT&CK mappings, 4-Tier LSASS Defense Hierarchy, and Rule Shadowing Map |
| 🧾 Audit & Policy Changes | [07 — Audit & Policy Change Events](./Wazuh-Home-SOC-Lab/07-Audit-and-Policy-Change-Events/) | Windows and Wazuh evidence for 13 selected events; service-stop and trust tests remain pending |
| ⚙️ Process & System Events | [08 — Process & System Events](./Wazuh-Home-SOC-Lab/08-Process-and-System-Events/) | Process creation and exit events, custom rule evidence and UAC token analysis |

**Key Engineering Lessons:** Fixing a 775-hit `VBoxService.exe` LSASS false-positive storm without blinding real credential dumping (`100103` → `100127` → `100128` → `100129`), mapping Wazuh rule shadowing (`60141`, `60106`, `92653`, `60122`), fixing username-rename evasion with SID `-500`, and tuning Wazuh's own SCA `secedit` self-scan alerts (`92066`).

→ [**Explore full Wazuh Home SOC Lab**](./Wazuh-Home-SOC-Lab)

---

## 🧰 Skills & Tools

| Area | Tools / Topics |
|------|----------------|
| **Log Analysis** | Windows Event Viewer, Security/System/PowerShell logs, Sysmon |
| **SIEM** | Wazuh 4.14.5 — Docker deployment, agent enrollment & troubleshooting, alert triage, rule tuning, MITRE ATT&CK mapping |
| **Network Analysis** | Wireshark, Nmap, TCP/UDP, DNS, DHCP, Kerberos, SMB, LDAP, RDP |
| **Environment** | Windows Server 2022, Active Directory, VirtualBox, Linux |
| **Concepts** | Brute-force detection, persistence, privilege escalation, log tampering, lateral movement |
| **Documentation** | Markdown, GitHub, evidence-based lab write-ups |

---

## 🗺️ Roadmap

- [x] Networking and 12 core protocol labs (Wireshark captures & attack notes)
- [x] Windows Event Log analysis (95+ Event IDs across all 8 categories, including Sysmon)
- [x] Web app SOC monitoring dashboard (CX Arena `v3.18` + Electron app)
- [x] SIEM: Wazuh 4.14.5 Home SOC Lab (Docker + Windows Server 2022 DC + Sysmon64)
- [x] 20 Core Detection Labs (Account Management, Chained Attacks, L1 Triage SOP, & 13 Kerberos/AD/ACL Attack & Defense Labs)
- [x] Custom Wazuh detection and tuning rules, with a shadowing map and 4-tier LSASS hierarchy
- [x] All 27 Windows Account Management Events verified end-to-end in Wazuh
- [x] Map all 14 Logon & Authentication events in Wazuh
- [ ] Continue validating the remaining Windows and Sysmon categories
- [ ] Publish structured Medium / Dev.to technical blogs on Wazuh detection engineering
- [ ] SIEM: Splunk, Snort & Malware analysis basics

---

## 📫 Let's Connect

I'm actively looking for **SOC Analyst / Blue Team opportunities**.

- 💼 [LinkedIn: Muhammad Awais Javed](https://www.linkedin.com/in/muhammad-awais-javed-287bb43b9)
- 🧠 [TryHackMe: awaisjaved7141](https://tryhackme.com/p/awaisjaved7141)
- 💻 [GitHub: awaisjaved-soc](https://github.com/awaisjaved-soc)

<div align="center">

*⭐ If you find these labs useful, feel free to star the repo.*

</div>
