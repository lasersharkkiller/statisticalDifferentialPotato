# Akira - GTI profile

Generated 2026-12-22 from Google Threat Intelligence curated collections.
Matched GTI collection **Akira** ($(@{id=threat-actor--daa60c0c-8339-590f-b112-23bdb18f4e9c; type=collection; links=; attributes=; context_attributes=}.id)), validated against name/alt_names.

| Field | Value |
|---|---|
| GTI name | Akira |
| Alt names | Gold Sahara; Howling Scorpius; Punk Spider |
| Source region |  |
| Targeted regions | US; CA; DE; IT; GB; CH; ES; BR; AU; AT; FR; NL; SE; BE; GR |
| Targeted industries | Defense; Agriculture; Automotive; Chemical; Civil society; Construction; Education; Energy; Finance; Government, Administration; Health; Hospitality; Legal; Manufacturing; News - Media |
| Motivations | @{description=; value=Financial Gain; last_seen=; first_seen=; confidence=crowdsourced} |
| First / last seen | 1682467200 / 1796256000 |
| Counters | files 82; domains 1; ips 0; urls 0; refs 23 |

## Description

*Last Updated: 2026-12-22*
*Disclaimer: This profile was automatically generated using AI from observed data leak site (DLS) telemetry, sensitive-source reporting, reports from Google Threat Intelligence Group (GTIG), and open-source reporting.*

### 1. Executive Summary

Akira is a prolific ransomware-as-a-service (RaaS) offering that is associated with variants of REDBIKE and WILDMORPH ransomware. Emerging in March 2023, the brand has established itself as one of the most active extortion operations in the cybercrime landscape. To date, Akira has publicly disclosed over 1,600 victim organizations (see Section 2 for live telemetry) based across North America, Europe, and Australia, extracting an estimated $244.17 million USD in illicit proceeds. Akira primarily targets small-to-medium enterprises (SMEs) and critical infrastructure across Manufacturing, Healthcare, Education, Financial Services, and Information Technology, with some observed intrusions conducted in under one hour.

### 2. Observed DLS Telemetry & Operational Metrics

| Metric | Value |
|:---|:---|
| Extortion Brand Name | Akira |
| Known Brand Aliases | Gold Sahara, Howling Scorpius, Punk Spider |
| Associated Malware Families | REDBIKE (aka Akira), REDBIKE.LINUX, WILDMORPH (aka akira_v2, MEGAZORD), WILDMORPH.LINUX (aka akira_v2) |
| Total Disclosed Victims | 1600 |
| Observed DLS Window | 2023-04-26 to 2026-12-14 (1329 calendar days · 569 active disclosure days, ~3.6 years) |
| Operational Cadence | ~36.6 victims / month (~8.4 victims / week) |
| Peak Activity Surge | 2025-11 with 87 disclosures (5.4% of total volume) |
| Recent Activity Trend | 27 claims in last 30 days of observed activity (ending 2026-12-14, vs 38 prior) |
| Global Breadth | 58 distinct countries impacted |
| Top Targeted Regions | United States (68.7%), Canada (5.8%), Germany (3.9%), Italy (2.6%), United Kingdom (1.9%) |
| Top Targeted Sectors | Manufacturing (23.9%), Construction & Engineering (16.3%), Legal & Professional Services (15.4%), Retail (8.4%), Financial Services (6.9%) |
| Critical Infrastructure Exposure | 12.7% (203 disclosures) across Healthcare, Energy, Finance, and Government |

### 3. Data Leak Site (DLS) Infrastructure

**Total Observed DLS Domains:** 1 (sorted by observed activity window)

| Infrastructure Role | Onion / Clearnet Domain | Observed Activity Window | Operational Status & Notes |
| :--- | :--- | :--- | :--- |
| **Primary DLS Portal** | `akiral2iz6a7qgd3ayp3l6yub7xx2uep76idk3u2kollpj5z3z636bad[.]onion` | 2023-04-26 to 2026-12-14 | Active (1,600 observed victim disclosures) |

#### DLS Screenshot (Observation Date: 2026-10-23)

![](https://www.virustotal.com/api/v3/collections/threat-actor--daa60c0c-8339-590f-b112-23bdb18f4e9c/images/500b29f7-a699-4ea4-8884-ae24603a4695)

### 4. Extortion Lifecycle & Pressure Tactics

* **Multifaceted Extortion Model**: Affiliates systematically exfiltrate sensitive corporate documents, financial statements, cyber insurance policies, and intellectual property prior to executing domain-wide or hypervisor-level encryption, leveraging both operational paralysis and data exposure threats.
* **Data-Theft-Only & Secondary Market Monetization**: In addition to standard multifaceted extortion operations, Akira operators explicitly threaten in their ransom notes to sell stolen databases, source code, and trade secrets to multiple dark market buyers simultaneously before publishing the full archives on their Tor leak blog (`akiral2iz6a7qgd3ayp3l6yub7xx2uep76idk3u2kollpj5z3z636bad[.]onion`).
* **Tailored Financial & Cyber Insurance Demands**: Operators analyze stolen bank statements, balance sheets, and active cyber insurance policies to calibrate ransom demands—ranging from **USD 200,000 to over USD 4,000,000**—while offering time-sensitive discounts for rapid settlement within 24 hours.
* **Segregated Terminal Negotiation Portal**: Each victim receives a hardcoded, unique victim path (`/d/<VICTIM_ID>`) and access code in `akira_readme.txt` / `powerranges.txt` to authenticate into an interactive Tor chat room, where operators provide proof-of-decryption for test files and promise a post-payment security audit report.

### 5. Ecosystem Overlaps
* **GTIG Tracked Operator & Affiliate Clusters**: Google Threat Intelligence Group (GTIG) tracks the overarching Akira RaaS operation alongside affiliate intrusion clusters.
* **Post-Conti Lineage & Codebase Reuse**: Technical analysis of Akira's early payloads reveals substantial source code reuse, shared directory bypass routines, identical file-tail formatting, and exclusion lists directly derived from the leaked codebase of **Conti**.
* **Affiliate & Brand Overlaps**: On-chain cryptocurrency tracking demonstrates direct fund-mingling with legacy Conti-affiliated brands, including **Karakurt**, **Black Basta**, and **BlackByte**.
* **Shared Money Laundering Infrastructure**: Akira utilizes identical Defiway cryptocurrency laundering infrastructure as the **Fog** ransomware operation, indicating a centralized laundering network or shared back-end operator.
* **Shared Wallet Clusters**: Akira operators share a specific two-address cryptocurrency wallet cluster and payment routing bridge with **Frag** ransomware, which Akira utilized exclusively between late 2024 and June 2025.

### 6. Ransomware Evolution & Cryptographic Architecture
1. **C++ Windows & Linux/ESXi Era (March-April 2023)**:
* Launched Windows payload compiled in C++ utilizing hybrid ChaCha20/RSA encryption, appending the `.akira` extension.
* Developed Linux/VMware ESXi Crypto++ build to isolate and encrypt virtualized server infrastructure.
2. **The Rust "Megazord" Shift (August 2023)**:
* Completely rewrote the Windows ransomware in the Rust programming language to evade signature-based AV/EDR detection and increase reverse-engineering complexity.
* Systematically renamed target files with the `.powerranges` extension and dropped corresponding `powerranges.txt` ransom notes.
3. **Akira_v2 & Nutanix AHV Hypervisor Targeting (Late 2024-2025)**:
* Introduced unified "Akira_v2" builds incorporating anti-analysis Build IDs and hypervisor command-line flags (`--vmonly`, `--stopvm`).
* Expanded beyond VMware ESXi and Microsoft Hyper-V in June 2025 to encrypt **Nutanix Acropolis Hypervisor (AHV)** virtual machine disk files, appending the `.akiranew` extension.

#### Cryptographic Implementation & Decryptors
* **Intermittent Block Encryption**: Encrypts data blocks in alternating intervals to accelerate encryption cycles on large databases while writing `.arika` checkpoint state files to prevent accidental file corruption.

#### Avast Decryptor Flaw & Patch Timeline

* On **June 29, 2023**, security firm Avast released a public decryptor exploiting a key derivation flaw in Akira's C++ partial encryption routine.
* Within **3 days (July 2, 2023)**, Akira developers patched the vulnerability in subsequent builds and accelerated their migration to Rust compilation (*Megazord*), rendering the public decryptor obsolete for all subsequent and active variants.

### 7. Initial Access & Exploitation

* **CVE-2020-3259**: Cisco ASA and FTD memory disclosure vulnerability permitting remote extraction of session credentials.
* **CVE-2023-20269**: Cisco ASA and FTD unauthorized access vulnerability enabling password spray and VPN tunnel hijacking.
* **CVE-2023-27532**: Veeam Backup & Replication credential exposure vulnerability allowing unauthenticated backup infrastructure access.
* **CVE-2024-37085**: VMware ESXi authentication bypass vulnerability allowing domain users in ESX Admins group full root access.
* **CVE-2024-40766**: SonicWall SonicOS improper access control vulnerability permitting unauthorized management access and credential theft.

### 8. Observed Intrusion Tradecraft & Tooling

* **Initial Access Vectors:** Exploitation of perimeter VPN and firewall appliances lacking multi-factor authentication (MFA), particularly Cisco ASA/FTD and SonicWall SSLVPN devices, alongside compromised RDP credentials.
* **Discovery & Credential Access:** Active Directory enumeration using `AdFind`, `nltest`, `net group`, and `BloodHound`/`SharpHound` alongside LSASS credential dumping via `comsvcs.dll`, `Mimikatz`, and `Veeam` backup credential extraction.
* **Defense Evasion & Persistence:** Abuse of legitimate remote monitoring and management (RMM) tools (`AnyDesk`, `RustDesk`, `ScreenConnect`) and Bring Your Own Vulnerable Driver (BYOVD) techniques to terminate endpoint detection and response (EDR) agents.
* **Exfiltration Channels:** High-speed data staging via `WinRAR` or `7-Zip` followed by exfiltration to attacker-controlled cloud storage (`MEGA`) or SFTP servers using `Rclone`, `FileZilla`, and `WinSCP`.

### 9. Detection Opportunities & Threat Hunting Focus

#### Endpoint & Hypervisor Hunting Opportunities
* **Volume Shadow Copy Deletion via PowerShell WMI**: Monitor for `powershell.exe -Command "Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete;}"` executed immediately prior to `.akira`, `.powerranges`, or `.akiranew` file creation.
* **BYOVD Kernel Driver Loading**: Alert on creation and loading of vulnerable kernel drivers targeting EDR processes.
* **Hypervisor Command-Line Arguments**: Hunt for ESXi and Nutanix AHV shell invocations passing `--vmonly`, `--stopvm`, `-p`, or `-n` parameters, or unauthorized creation of an Active Directory group named `ESX Admins` (CVE-2024-37085).
* **Exfiltration & Tunneling Artifacts**: Detect execution of `rclone.exe`, `WinRAR.exe` multi-volume archiving, `cloudflared.exe`, `ngrok.exe`, and `AnyDesk.exe` originating from administrative shares or VPN service accounts.

### 10. Ransom Note Artifacts

#### `akira_readme.txt` (MD5: `de49e2e3eeb866fc517949893ed74bed`)

```text
Hi friends,

Whatever who you are and what your title is if you're reading this it means the internal infrastructure of your company is fully or partially dead, all your backups - virtual, physical - everything that we managed to reach - are completely removed. Moreover, we have taken a great amount of your corporate data prior to encryption.

Well, for now let's keep all the tears and resentment to ourselves and try to build a constructive dialogue. We're fully aware of what damage we caused by locking your internal sources. At the moment, you have to know:

1. Dealing with us you will save A LOT due to we are not interested in ruining your financially. We will study in depth your finance, bank & income statements, your savings, investments etc. and present our reasonable demand to you. If you have an active cyber insurance, let us know and we will guide you how to properly use it. Also, dragging out the negotiation process will lead to failing of a deal.

2. Paying us you save your TIME, MONEY, EFFORTS and be back on track within 24 hours approximately. Our decryptor works properly on any files or systems, so you will be able to check it by requesting a test decryption service from the beginning of our conversation. If you decide to recover on your own, keep in mind that you can permanently lose access to some files or accidently corrupt them - in this case we won't be able to help.

3. The security report or the exclusive first-hand information that you will receive upon reaching an agreement is of a great value, since NO full audit of your network will show you the vulnerabilities that we've managed to detect and used in order to get into, identify backup solutions and upload your data.

4. As for your data, if we fail to agree, we will try to sell personal information/trade secrets/databases/source codes - generally speaking, everything that has a value on the darkmarket - to multiple threat actors at ones. Then all of this will be published in our blog - hxxps://akiral2iz6a7qgd3ayp3l6yub7xx2uep76idk3u2kollpj5z3z636bad[.]onion.

5. We're more than negotiable and will definitely find the way to settle this quickly and reach an agreement which will satisfy both of us.

If you're indeed interested in our assistance and the services we provide you can reach out to us following simple instructions:

1. Install TOR Browser to get access to our chat room - hxxps://www[.]torproject[.]org/download/.

2. Paste this link - hxxps://akiralkzxzq2dsrzsrvbr2xgbbu2wgsmxryd4csgfameg52n7efvr2id[.]onion.

3. Use this code - <REDACTED_ACCESS_CODE> - to log into our chat.

Keep in mind that the faster you will get in touch, the less damage we cause.
```


