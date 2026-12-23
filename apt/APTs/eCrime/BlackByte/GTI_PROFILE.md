# BlackByte - GTI profile

Generated 2026-12-22 from Google Threat Intelligence curated collections.
Matched GTI collection **BlackByte** ($(@{id=threat-actor--f28b7309-6faf-506b-af75-1b0a03fd649f; type=collection; links=; attributes=; context_attributes=}.id)), validated against name/alt_names.

| Field | Value |
|---|---|
| GTI name | BlackByte |
| Alt names | Blackbyte-Crux |
| Source region |  |
| Targeted regions | US; GB; IT; MX; CA; CL; BR; PL; CH; AU; ES; JP; VN; IN; CN |
| Targeted industries | Defense; Agriculture; Automotive; Chemical; Civil society; Construction; Education; Energy; Finance; Government, Administration; Health; Hospitality; Legal; Manufacturing; News - Media |
| Motivations | @{last_seen=; confidence=crowdsourced; value=Financial Gain; description=; first_seen=} |
| First / last seen | 1629849600 / 1780790400 |
| Counters | files 1; domains 8; ips 0; urls 0; refs 8 |

## Description

*Last Updated: 2026-12-22*
*Disclaimer: This profile was automatically generated using AI from observed data leak site (DLS) telemetry, sensitive-source reporting, reports from Google Threat Intelligence Group (GTIG), and open-source reporting.*

### 1. Executive Summary

BlackByte is an extortion brand and closed-to-semi-open Ransomware-as-a-Service (RaaS) platform that debuted operationally in July 2021. Sourced in early iterations from code lineages tied to the broader post-Conti cybercrime ecosystem, the operation functions on a multifaceted extortion model combining corporate data theft, systemic local and network volume encryption, and public shaming via Tor-hosted Data Leak Site (DLS) nodes. BlackByte operators manage core platform infrastructure—including Tor negotiation consoles, private leak mirrors, ransomware, and data storage—while granting vetted affiliate teams access to deploy custom payloads across compromised enterprise perimeters.

Public disclosures across the BlackByte DLS reveal a global extortion posture with financial demands typically ranging from several hundred thousand dollars to upwards of several million dollars payable in Bitcoin (BTC) or Monero (XMR). Consistent with historic post-Soviet cybercrime norms, the core ransomware explicitly embeds locale and language-checking logic designed to abort execution if an affected system is configured with Russian or Commonwealth of Independent States (CIS) keyboard layouts and system regional identifiers. While BlackByte maintains an opportunistic posture across international targets, victim disclosures demonstrate opportunistic targeting across diverse commercial and industrial sectors (see Section 2 for live victim and sector distributions).

### 2. Observed DLS Telemetry & Operational Metrics

| Metric | Value |
|:---|:---|
| Extortion Brand Name | BlackByte |
| Known Brand Aliases | Blackbyte-Crux |
| Associated Malware Families | BLACKBYTE, ExByte |
| Total Disclosed Victims | 143 |
| Observed DLS Window | 2021-08-25 to 2025-07-30 (1436 calendar days · 77 active disclosure days, ~3.9 years) |
| Operational Cadence | ~3.0 victims / month (~0.7 victims / week) |
| Peak Activity Surge | 2021-10 with 14 disclosures (9.8% of total volume) |
| Recent Activity Trend | 9 claims in last 30 days of observed activity (ending 2025-07-30, vs 0 prior) |
| Global Breadth | 34 distinct countries impacted |
| Top Targeted Regions | United States (49.7%), United Kingdom (6.3%), Italy (4.2%), Mexico (3.5%), Canada (2.8%) |
| Top Targeted Sectors | Manufacturing (21.0%), Construction & Engineering (11.9%), Financial Services (7.7%), Retail (7.7%), Legal & Professional Services (7.0%) |
| Critical Infrastructure Exposure | 21.0% (30 disclosures) across Healthcare, Energy, Finance, and Government |

### 3. Data Leak Site (DLS) Infrastructure

**Total Observed DLS Domains:** 8 (sorted by observed activity window)

| Infrastructure Role | Onion / Clearnet Domain | Observed Activity Window | Operational Status & Notes |
| :--- | :--- | :--- | :--- |
| Historical DLS Mirror | `f5uzduboq4fa2xkjloprmctk7ve3dm46ff7aniis66cbekakvksxgeqd[.]onion` | 2021-09-30 to 2026-06-07 | Historical / Inactive (37 observed victim disclosures) |
| Historical Primary DLS | `dounczge5jhw4iztnnpzp54kd4ot3tikhjsimurtcewqssgye6vvrhqd[.]onion` | 2025-07-18 to 2025-07-30 | Historical / Inactive (11 observed victim disclosures) |
| Historical DLS Mirror | `53d5skw4ypzku4bfq2tk2mr3xh5yqrzss25sooiubmjz67lb3gdivcad[.]onion` | 2024-03-14 to 2024-09-30 | Historical / Inactive (2 observed victim disclosures) |
| Historical DLS Mirror | `jbeg2dct2zhku6c2vwnpxtm2psnjo2xnqvvpoiiwr5hxnc6wrp3uhnad[.]onion` | 2022-08-23 to 2023-10-17 | Historical / Inactive (63 observed victim disclosures) |
| Historical DLS Mirror | `6iaj3efye3q62xjgfxyegrufhewxew7yt4scxjd45tlfafyja6q4ctqd[.]onion` | 2021-08-25 to 2022-11-05 | Historical / Inactive (3 observed victim disclosures) |
| Historical DLS Mirror | `ce6roic2ykdjunyzazsxmjpz5wsar4pflpoqzntyww5c2eskcp7dq4yd[.]onion` | 2022-05-05 to 2022-07-06 | Historical / Inactive (16 observed victim disclosures) |
| Historical DLS Mirror | `dlyo7r3n4qy5fzv4645nddjwarj7wjdd6wzckomcyc7akskkxp4glcad[.]onion` | 2022-02-09 to 2022-03-07 | Historical / Inactive (10 observed victim disclosures) |
| Historical DLS Mirror | `blackmax7su6mbwtcyo3xwtpfxpm356jjqrs34y4crcytpw7mifuedyd[.]onion` | 2021-10-06 to 2021-10-06 | Historical / Inactive (1 observed victim disclosures) |

### 4. Extortion Lifecycle & Pressure Tactics

BlackByte enforces multifaceted extortion workflows engineered to exert immediate operational and reputational leverage against victim executives. Intrusions transition through four distinct pressure phases:

1. **Pre-Encryption Staging and Exfiltration:** Affiliates identify high-value operational repositories, finance databases, and PII. Files are compressed into RAR archives using standard tools or automated custom exfiltration binaries such as `ExByte`. Data is staged and transferred directly to operator-controlled infrastructure or anonymous file repositories prior to launching the payload.
2. **Access Isolation and Ransom Drop:** Upon ransomware detonation, all accessible local disks and mapped network shares are encrypted. The malware generates the interactive ransom note `BlackByte_restoremyfiles.hta` across encrypted directories. The executable issues physical print commands via local spoolers ("print bombing") to force connected network printers to output hardcopy ransom notes simultaneously.
3. **Timed Negotiations:** Victims are directed to an individualized Tor portal requiring a designated victim ID or access key. A strict negotiation window (typically 5 to 7 days) is initialized via a dynamic countdown timer. If communication is not initiated within the window, the platform initiates incremental ransom escalation.
4. **Staged DLS Disclosures:** If negotiations break down, BlackByte operators publish proof-of-compromise directory trees (including structure dumps such as exfiltrated directory listings) to validate breach severity. Continued refusal leads to progressive data releases: initially auctioning the full dataset, then selling raw download access, and ultimately dumping the unencrypted archives publicly.

### 5. Ecosystem Overlaps

BlackByte emerged in mid-2021 as an offshoot originating within the broader decentralized diaspora of the Conti ransomware operation. The group shares tactical markers, code patterns, and affiliate overlap with contemporaneous Russian-nexus operations. Unlike legacy single-vector ransomware payloads, BlackByte underwent multiple complete rewrites to evade static and dynamic security detections:
- **Phase 1 (C# / .NET):** Initial 2021 variants were constructed in C#/.NET. These relied on a flawed symmetric master key exchange implementation that permitted early third-party decrypter generation before operators resolved the cryptographic oversight.
- **Phase 2 (Go / Golang):** Operators ported the payload to Go in early 2022 to improve cross-architecture execution speed, anti-analysis complexity, and evasion of Windows Defender signatures.
- **Phase 3 (C/C++ / BlackByteNT):** The current iteration, known as BlackByteNT, was rebuilt in native C/C++ . This version features sophisticated execution flow obfuscation, API hashing, memory stripping, and kernel-level endpoint detection evasion.

Affiliate payouts and victim extortion ransoms are systematically laundered through multi-hop cryptocurrency mixers, privacy tokens, and peeled wallet transactions to obfuscate on-chain attribution.

### 6. Ransomware Evolution & Cryptographic Architecture

The core BlackByte ransomware architecture is engineered for rapid execution, endpoint isolation, and defense evasion:
- **Binary Architecture & Packing:** Compiled primarily as a native 64-bit PE executable (`.exe`) or Dynamic Link Library (`.dll`), frequently packed using custom crypters or modified UPX structures to disguise API import tables.
- **Concurrency & Worker Pool:** The ransomware enumerates local storage, physical volumes, and accessible Server Message Block (SMB) network shares, initializing multi-threaded worker pools to maximize I/O throughput.
- **Cryptographic Primitives:** Modern BlackByteNT builds employ hybrid encryption utilizing the ChaCha20 stream cipher (or AES-256 in CBC/GCM mode) for high-speed file encryption, paired with asymmetric RSA-2048 or Curve25519 public keys to wrap and seal per-file session keys into file footers.
- **Intermittent Encryption:** To defeat heuristic analysis and accelerate completion, BlackByte implements partial and intermittent encryption schemes, encrypting alternating byte blocks within files exceeding specific file-size thresholds.
- **Appended Extensions:** Encrypted files historically received the `.blackbyte` extension; newer BlackByteNT iterations append the extension `.blackbytent_h`.
- **Anti-EDR / BYOVD Mechanics:** BlackByte is distinguished by its use of the "Bring Your Own Vulnerable Driver" (BYOVD) technique. The ransomware drops legitimate, signed but vulnerable kernel drivers (such as `RTCore64.sys` from Micro-Star International, CVE-2019-16098) into `%SYSTEMDRIVE%\systemdata\`. Leveraging raw kernel Read/Write primitives, the malware locates and clears Kernel Notify Routines (including `PspCreateProcessNotifyRoutine`, `PspCreateThreadNotifyRoutine`, and `ObRegisterCallbacks`), blinding EDR/AV drivers without crashing the operating system.

### 7. Initial Access & Exploitation

* **CVE-2019-16098**: Micro-Star MSI RTCore64.sys kernel driver vulnerability exposing arbitrary physical memory and register read/write primitives.
* **CVE-2021-26855**: Microsoft Exchange Server server-side request forgery vulnerability (ProxyLogon) enabling unauthenticated mailbox access.
* **CVE-2021-27065**: Microsoft Exchange Server post-authentication arbitrary file write vulnerability allowing webshell deployment.
* **CVE-2021-31207**: Microsoft Exchange Server security feature bypass vulnerability (ProxyShell) allowing arbitrary file writes.
* **CVE-2021-34473**: Microsoft Exchange Server pre-auth path confusion vulnerability (ProxyShell) allowing remote code execution.
* **CVE-2021-34523**: Microsoft Exchange Server privilege elevation vulnerability (ProxyShell) permitting backend PowerShell access.
* **CVE-2024-37085**: VMware ESXi authentication bypass vulnerability allowing domain users in ESX Admins group full root access.

### 8. Observed Intrusion Tradecraft & Tooling

BlackByte affiliates employ multi-stage intrusion pipelines leveraging perimeter vulnerability exploitation and native administrative tooling:
- **Perimeter Exploitation:** Rapid weaponization of external-facing network devices and web applications. Primary entry points include Microsoft Exchange ProxyShell vulnerabilities (CVE-2021-34473, CVE-2021-34523, CVE-2021-31207), ProxyLogon (CVE-2021-26855, CVE-2021-27065), and hypervisor authentication bypass flaw CVE-2024-37085 in VMware ESXi.
- **Credential Compromise & Access:** Compromise of enterprise VPN portals via credential stuffing or valid credential reuse, followed by LSASS memory dumping via `comsvcs.dll` or `Mimikatz`.
- **Reconnaissance & Lateral Movement:** Execution of network discovery tools including `AdFind`, `NetScan`, and `PowerView`. Affiliates move laterally across Active Directory environments using Windows Management Instrumentation (WMI), PowerShell remoting, and SMB propagation using valid administrative credentials.
- **Remote Access Management (RMM):** Deployment of legitimate remote administration software including AnyDesk to maintain persistent interactive footholds across unmonitored subnets.

### 9. Detection Opportunities & Threat Hunting Focus

#### Process Execution & Living-off-the-Land Binaries (LOLBins)

During pre-encryption execution and defense evasion, BlackByte operators invoke specific command sequences to inhibit system recovery, terminate host telemetry, and remove forensic artifacts:

```powershell
# Shadow copy storage manipulation and Volume Shadow Copy destruction
vssadmin.exe resize shadowstorage /for=c: /on=c: /maxsize=401MB
vssadmin.exe resize shadowstorage /for=c: /on=c: /maxsize=unbounded
powershell.exe -Command "Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete; }"
wmic.exe shadowcopy delete /nointeractive

# System recovery inhibition and boot configuration tampering
wbadmin.exe delete catalog -quiet
bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures
bcdedit.exe /set {default} recoveryenabled no

# Defense evasion: Terminating anti-ransomware vaccines and security telemetry
schtasks.exe /Delete /TN "Raccine Rules Updater" /F
sc.exe config "SQLTELEMETRY" start= disabled
sc.exe stop "SQLTELEMETRY"

# Download of kernel debugging symbols for dynamic kernel routine patching
powershell.exe -command "(New-Object Net.WebClient).DownloadFile('hxxp://msdl[.]microsoft[.]com/download/symbols/ntkrnlmp.pdb/11D60DB07BA7433B923F49867DF515721/ntkrnlmp.pdb', 'CSIDL_SYSTEM_DRIVE\\systemdata\\ntkrnlmp.pdb')"
```

#### Service Creation

* Display Name: `AAAAAAAAAAAAAA!!!!!!!!!!!!!!!`
* Binary Path: `C:\systemdata\generalate`

#### Dropped Kernel Drivers (BYOVD)

* MSI Afterburner driver (`RTCore64.sys`) deposited under `C:\systemdata\` or `%TEMP%\`

#### Encrypted File Extensions

* `.blackbyte`
* `.blackbytent_h`

#### Ransom Note Formats

* `BlackByte_restoremyfiles.hta`
* `restoremyfiles.txt`


