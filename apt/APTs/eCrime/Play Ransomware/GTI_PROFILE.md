# Play Ransomware - GTI profile

Generated 2026-12-22 from Google Threat Intelligence curated collections.
Matched GTI collection **Play** ($(@{id=threat-actor--4bc2b245-5864-5626-95f5-60b89558bab9; type=collection; links=; attributes=; context_attributes=}.id)), validated against name/alt_names.

| Field | Value |
|---|---|
| GTI name | Play |
| Alt names |  |
| Source region |  |
| Targeted regions | US; CA; DE; GB; NL; SE; CH; FR; AU; CZ; AT; BE; IT; ES; PL |
| Targeted industries | Defense; Agriculture; Automotive; Chemical; Civil society; Construction; Education; Energy; Finance; Government, Administration; Health; Hospitality; Legal; Manufacturing; News - Media |
| Motivations | @{confidence=crowdsourced; description=; last_seen=; first_seen=; value=Financial Gain} |
| First / last seen | 1669766400 / 1796342400 |
| Counters | files 27; domains 6; ips 0; urls 0; refs 15 |

## Description

*Last Updated: 2026-12-22*
*Disclaimer: This profile was automatically generated using AI from observed data leak site (DLS) telemetry, sensitive-source reporting, reports from Google Threat Intelligence Group (GTIG), and open-source reporting.*

### 1. Executive Summary

Play (also tracked as PLAYCRYPT) is a prolific extortion brand and ransomware operation that initially emerged in late 2022. GTIG tracks the ransomware associated with this group as PLAYCRYPT. Unlike popular ransomware-as-a-service (RaaS) operations, where operators recruit affiliate members to deploy their ransomware, Play operates a closed ransomware group. The operators explicitly stated on their data leak site (DLS) that they do not run an affiliate program, indicating this enables victims to trust their claims as they are not dealing with third parties who might not consistently follow the established policies associated with their operations. To date, GTIG has only observed two threat clusters that have used the Play ransomware brand, with most intrusions attributed to UNC4769.

To date, the Play DLS has posted over 1,300 victims, spanning a variety of industry sectors. Although companies from over 40 countries have been listed on the DLS, the vast majority of victims are located in the United States.

### 2. Observed DLS Telemetry & Operational Metrics
| Metric | Value |
|:---|:---|
| Extortion Brand Name | Play |
| Associated Malware Families | PLAYCRYPT, PLAYCRYPT.LINUX, LILYPAD, GRIXBA |
| Total Disclosed Victims | 1340 |
| Observed DLS Window | 2022-11-30 to 2026-12-17 (1479 calendar days · 347 active disclosure days, ~4.0 years) |
| Operational Cadence | ~27.6 victims / month (~6.3 victims / week) |
| Peak Activity Surge | 2025-09 with 54 disclosures (4.0% of total volume) |
| Recent Activity Trend | 28 claims in last 30 days of observed activity (ending 2026-12-17, vs 18 prior) |
| Global Breadth | 45 distinct countries impacted |
| Top Targeted Regions | United States (74.8%), Canada (8.3%), Germany (3.1%), United Kingdom (2.9%), Netherlands (1.3%) |
| Top Targeted Sectors | Manufacturing (23.0%), Construction & Engineering (18.1%), Legal & Professional Services (11.5%), Retail (9.7%), Technology (8.5%) |
| Critical Infrastructure Exposure | 12.2% (164 disclosures) across Healthcare, Energy, Finance, and Government |

### 3. Data Leak Site (DLS) Infrastructure

**Total Observed DLS Domains:** 3 (sorted by observed activity window)

| Infrastructure Role | Onion / Clearnet Domain | Observed Activity Window | Operational Status & Notes |
| :--- | :--- | :--- | :--- |
| **Primary DLS Portal** | `j75o7xvvsm4lpsjhkjvb4wl2q6ajegvabe6oswthuaubbykk4xkzgpid[.]onion` | 2023-01-21 to 2026-12-17 | Active (137 observed victim disclosures) |
| Active DLS Mirror | `k7kg3jqxang3wh7hnmaiokchk7qoebupfgoik6rha6mjpzwupwtj25yd[.]onion` | 2022-11-30 to 2026-10-16 | Active (222 observed victim disclosures) |
| Historical DLS Mirror | `mbrlkbtq5jonaqkurjwmxftytyn2ethqvbxfu4rgjbkkknndqwae6byd[.]onion` | 2023-05-17 to 2026-01-02 | Historical / Inactive (981 observed victim disclosures) |

#### DLS Screenshot (Observation Date: 2026-09-25)

![](https://www.virustotal.com/api/v3/collections/threat-actor--4bc2b245-5864-5626-95f5-60b89558bab9/images/5dde2807-e4b8-4ea0-95f8-b317b5db1abe)

### 4. Extortion Lifecycle & Pressure Tactics

The extortion lifecycle implemented by the Play operation utilizes distinct pressure vectors engineered to enforce strict compliance while maintaining OPSEC:

- **Negotiation Initiation & Contact Flow**: Play victims are directed to establish communication using bespoke email addresses hosted on privacy-oriented or commercial webmail providers (e.g., `@gmx[.]de`, `@web[.]de`).
- **Staged Disclosure Mechanics**: Data disclosures follow a phased release model. An initial publication typically releases 10% to 20% of stolen materials (incorporating client identification and employee credentials). If the victim organization refuses to negotiate within designated countdown windows (typically 7 to 14 days), the complete exfiltrated archive is uploaded in split multi-part archives across public file-sharing platforms and onion storage mirrors.
- **Direct Multi-Channel Coercion**: Beyond email and DLS listings, operators have actively telephoned victim personnel—including corporate help desks, executive assistants, and customer service lines—demanding that leadership acknowledge the breach and respond to ransom demands under the threat of immediate regulatory reporting and competitive exposure.

### 5. Ecosystem Overlaps

While GTIG has only observed two threat clusters claiming to work with Play ransomware, the majority of PLAYCRYPT intrusions have been attributed to UNC4769. UNC4769 has demonstrated consistent tooling and intrusion procedures across incidents since late 2022.

### 6. Ransomware Evolution & Cryptographic Architecture

Play intrusions have involved both PLAYCRYPT and PLAYCRYPT.LINUX ransomware payloads:

- **Binary Implementation**: The Windows ransomware (PLAYCRYPT) and its Linux counterpart (PLAYCRYPT.LINUX) are developed in C++. Ransomware payloads are recompiled per intrusion campaign to generate distinct cryptographic file hashes and polymorphic execution profiles.
- **Cryptographic Primitives**: PLAYCRYPT utilizes hybrid public-key encryption:
* Symmetric encryption of targeted file data via high-performance stream or block ciphers (AES or ChaCha20 variants depending on build configuration).
* Asymmetric encapsulation using Curve25519 or RSA-4096 public keys embedded directly in the binary, ensuring that private decryption keys remain exclusively with the operators.
* Randomly generated per-file initialization vectors and session keys embedded in the encrypted file footer.
- **Intermittent Encryption**: To maximize performance and evade heuristics based on sustained file I/O, PLAYCRYPT employs intermittent encryption. The engine encrypts alternating blocks (e.g., encrypting every second or third block depending on total file size), successfully corrupting databases and virtual disks without processing the entire file volume.

#### VMware ESXi Targeting (PLAYCRYPT.LINUX)

* Designed specifically to shut down and encrypt virtual machine files (`.vmdk`, `.vmx`, `.vmsn`).
* Supports CLI flags for granular target control, enabling operators to selectively encrypt single files, bypass extension white-lists, or exclude specific hypervisor workloads.
- **Post-Encryption Mechanics**: The ransomware appends the `.play` extension to locked files, creates the ransom note `ReadMe.txt` at system drive roots, terminates running database services, clears system shadow copies, and executes command-line cleanup to evade forensic recovery.

### 7. Initial Access & Exploitation

* **CVE-2022-37969**: Microsoft Windows Common Log File System (CLFS) driver privilege escalation vulnerability to SYSTEM privileges.
* **CVE-2022-41040**: Microsoft Exchange Server Autodiscover SSRF vulnerability (ProxyNotShell) enabling authenticated backend PowerShell access.
* **CVE-2022-41082**: Microsoft Exchange Server remote code execution vulnerability (ProxyNotShell) via PowerShell remoting.
* **CVE-2023-28252**: Microsoft Windows Common Log File System (CLFS) privilege escalation vulnerability allowing SYSTEM privilege elevation.
* **CVE-2024-37085**: VMware ESXi authentication bypass vulnerability allowing domain users in ESX Admins group full root access.

### 8. Observed Intrusion Tradecraft & Tooling

Intrusions deploying PLAYCRYPT utilize standardized execution paths spanning initial access to final impact:

#### Initial Access

* Abuse of legitimate credentials over external Remote Desktop Protocol (RDP) gateways and enterprise Virtual Private Networks (VPNs).
* Exploitation of perimeter edge devices and unpatched enterprise servers, including FortiOS SSL-VPN vulnerabilities, Microsoft Exchange OWASSRF/ProxyNotShell chains (CVE-2022-41040, CVE-2022-41082) and SonicWall appliance footholds.
* Chained privilege escalation and remote code execution in Remote Monitoring and Management (RMM) platforms such as SimpleHelp.

#### Privilege Escalation

* Exploitation of Windows Common Log File System (CLFS) vulnerabilities, notably CVE-2022-37969.
* Exploitation of VMware ESXi Active Directory integration flaw CVE-2024-37085 by creating the "ESX Admins" domain group to gain hypervisor administrative rights.
* Active Directory database dumping (`NTDS.dit`) via `ntdsutil`, `esentutl`, and volume shadow extraction.
* Credential harvesting via Mimikatz, Kerberoasting, and Internal Monologue.

#### Defense Evasion & Security Neutralization

* Manipulation of Microsoft Defender via `mpcmdrun.exe` definition wiping and registry disabling (`DisableAntiSpyware`).
* Termination of endpoint security agents (ESET, Sophos) and use of partition managers to purge EDR/EPP services from disk.
* Disabling ESXi firewall enforcement (`esxcli network firewall unload`) and relaxing unsigned execution restrictions (`execInstalledOnly=0`).

#### Lateral Movement & Data Exfiltration

* Movement via PsExec, RDP (enabling `DisableRestrictedAdmin` for pass-the-hash authentication), and LILYPAD.
* Data archival via 7-Zip and WinRAR, followed by exfiltration over WinSCP, custom FTP staging, or cloud services like SendSpace.

### 9. Detection Opportunities & Threat Hunting Focus

#### Process Execution & Living-off-the-Land Binaries (LOLBins)

Execution monitoring should trigger on the following command-line patterns utilized during privilege escalation, reconnaissance, service inhibition, and defense tampering:

```cmd
:: Active Directory Database Staging & Registry Extraction
ntdsutil "ac in ntds" "ifm" "cr fu C:\Perflogs\1" q q
esentutl.exe /y /vss c:\windows\system32\config\system /d c:\windows\temp\system.save
reg save hklm\system c:\Users\Public\music\system.save

:: Host Reconnaissance & Domain Enumeration
powershell Import-Module ActiveDirectory; Get-ADComputer -Filter {enabled -eq $true} -properties * | select comment, description, Name, DNSHostName, OperatingSystem, LastLogonDate, ipv4address | Export-CSV C:\Users\Public\Music\AllWindows.csv -NoTypeInformation -Encoding UTF8
Search-ADAccount -PasswordNeverExpires | where {$_.enabled} | FT Name,ObjectClass -A

:: Defense Impairment (Windows Defender Neutralization)
"c:\Program Files\Windows Defender\mpcmdrun.exe" -RemoveDefinitions -All
powershell Set-MpPreference -DisableIOAVProtection $true
cmd /c reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f

:: Remote Desktop Restricted Admin Mode Enabling
cmd.exe /Q /c powershell New-ItemProperty -Path HKLM:\System\CurrentControlSet\Control\Lsa -Name DisableRestrictedAdmin -Value 0 -PropertyType DWORD -Force

:: Backup Invalidation & Log Tampering
wmic shadowcopy delete /nointeractive
vssadmin delete shadows /all /quiet
wevtutil.exe cl "Windows PowerShell"
wevtutil.exe cl "Security"
wevtutil.exe cl "System"

:: Database & Application Service Termination
powershell "$a = Get-Service -Displayname '*Exchange*'; foreach($item in $a){ Stop-Service -Name $item.Name -Force; Set-Service -Name $item.Name -StartupType disabled };"
powershell "$s = Get-Service -Displayname '*SQL*'; foreach($item in $s){ Stop-Service -Name $item.Name -Force; Set-Service -Name $item.Name -StartupType disabled };"
```

For VMware ESXi hypervisor environments, monitor execution of the following shell sequences:

```bash
# Hypervisor Firewall and Execution Security Dismantling
esxcli system settings kernel set -s=execinstalledonly -v false
esxcli system settings advanced set -o /User/execInstalledOnly -i 0
esxcli network firewall unload
nohup ./XXX
```

#### Host-Based & Memory Indicators

- **Staging Directories**: `C:\Users\Public\Music\`, `C:\Perflogs\1\`, `C:\Windows\Temp\`
- **Known Dropped Utilities**: `Grixba.exe`, `Lilypad.exe`, `system.save`, `AllWindows.csv`
- **Encrypted Extension**: `.play`
- **Ransom Note Filename**: `ReadMe.txt`
- **Persistent User Accounts**: Creation of administrative local/domain users such as `Admon` with hardcoded credentials or automated randomized usernames piped to `\Windows\Temp\`.

### 10. Ransom Note Artifacts

#### `ReadMe.txt` (MD5: `fe5934e29061fdab38eef6edd5005154`)

```text
Your network has been encrypted. Your private, personal, corporate, confidential data has been stolen.
If you do not resolve the issue, your data will be published on our leak portal.
News portal, tor network links:
ipi4tiumgzjsym6pyuzrfqrtwskokxokqannmd6sa24shvr7x5kxdvqd[.]onion
j75o7xvvsm4lpsjhkjvb4wl2q6ajegvabe6oswthuaubbykk4xkzgpid[.]onion
If we have not responded to you by email within 12 hours, please leave your contact information on the website in the contact tab.
contact email: Nicolebackserami3@gmx[.]net
PLAY Ransomware Team
```


