# ShinyHunters - GTI profile

Generated 2026-12-22 from Google Threat Intelligence curated collections.
Matched GTI collection **ShinyHunters** ($(@{id=threat-actor--0fd3179e-741e-566f-b0fa-768d355e2ae6; type=collection; links=; attributes=; context_attributes=}.id)), validated against name/alt_names.

| Field | Value |
|---|---|
| GTI name | ShinyHunters |
| Alt names |  |
| Source region |  |
| Targeted regions | US; CH; DE; FR; GB; NL; JP; SE; CA; AU; VN; IL; CO; IE; ES |
| Targeted industries | Automotive; Civil society; Education; Energy; Finance; Government, Administration; Health; Hospitality; Legal; Manufacturing; News - Media; Oil and Gas; Retail; Technology; Telecoms |
| Motivations | @{last_seen=; value=Financial Gain; confidence=crowdsourced; first_seen=; description=} |
| First / last seen | 1759449600 / 1795651200 |
| Counters | files 11; domains 4; ips 0; urls 0; refs 0 |

## Description

*Last Updated: 2026-12-22*
*Disclaimer: This profile was automatically generated using AI from observed data leak site (DLS) telemetry, sensitive-source reporting, reports from Google Threat Intelligence Group (GTIG), and open-source reporting.*

### 1. Executive Summary

ShinyHunters is a premier multifaceted extortion brand and cybercriminal enterprise that initially debuted in 2020. The operation historically established its brand identity through massive, high-impact database compromises, cloud tenant breaches, and subsequent auction listings on underground cybercrime venues. Over its operational lifecycle, the brand has shifted from an exclusive closed-core data extortion operation into a multifaceted extortion brand and emerging Ransomware-as-a-Service (RaaS) platform, advertising services under joint banners such as "Scattered Lapsus\$ Hunters".

The extortion brand's operational philosophy differs markedly from traditional post-Soviet affiliate networks. ShinyHunters and ShinySp1d3r enforce explicit geographic targeting prohibitions—excluding Commonwealth of Independent States (CIS) countries, Russia, Belarus, and China—while frequently demonstrating an adversarial posture toward law enforcement, security vendors, and rival ransomware operations. When executing intrusions, the group couples technical compromises with aggressive social engineering and psychological warfare, publicizing verbatim statements to coerce corporate executives:

> *"THIS SITE HAS BEEN SEIZED BY ShinyHunters"*
> *"Get your bosses in front of the white board in the war room. Clock is ticking moron. Kindly excuse our unprofessionalism."*

Ransom demands levied by the brand are calibrated against the target's estimated enterprise capitalization, often ranging into eight-figure sums or demanding fractional quotas of a victim's perceived liquidity. Targeting is opportunistic and global in scope, with extensive compromises across North America, Europe, Asia-Pacific, and Latin America. Primary industrial targeting spans diverse enterprise verticals alongside extensive downstream exposures across enterprise customer relationship management (CRM) and cloud identity ecosystems (see Section 2 for live sector metrics).

### 2. Observed DLS Telemetry & Operational Metrics

| Metric | Value |
|:---|:---|
| Extortion Brand Name | ShinyHunters |
| Total Disclosed Victims | 144 |
| Observed DLS Window | 2025-10-03 to 2026-10-01 (364 calendar days · 50 active disclosure days, ~1.0 years) |
| Operational Cadence | ~12.0 victims / month (~2.8 victims / week) |
| Peak Activity Surge | 2025-10 with 44 disclosures (30.6% of total volume) |
| Recent Activity Trend | 7 claims in last 30 days of observed activity (ending 2026-10-01, vs 17 prior) |
| Global Breadth | 18 distinct countries impacted |
| Top Targeted Regions | United States (72.9%), Switzerland (4.2%), Germany (3.5%), France (2.8%), United Kingdom (2.1%) |
| Top Targeted Sectors | Retail (19.4%), Technology (16.7%), Financial Services (13.2%), Healthcare (9.7%), Education (7.6%) |
| Critical Infrastructure Exposure | 27.8% (40 disclosures) across Healthcare, Energy, Finance, and Government |

### 3. Data Leak Site (DLS) Infrastructure

**Total Observed DLS Domains:** 5 (sorted by observed activity window)

| Infrastructure Role | Onion / Clearnet Domain | Observed Activity Window | Operational Status & Notes |
| :--- | :--- | :--- | :--- |
| Active DLS Mirror | `shnyhntww34phqoa6dcgnvps2yu7dlwzmy5lkvejwjdo6z7bmgshzayd[.]onion` | 2026-04-11 to 2026-11-26 | Active (73 observed victim disclosures) |
| **Primary DLS Portal** | `espeonsh2drryv4bsonur5ud7d6gooho2mvktqdmakdpoxkwwersinid[.]onion` | 2026-10-01 to 2026-10-01 | Active (2 observed victim disclosures) |
| Historical DLS Mirror | `toolatedhs5dtr2pv6h5kdraneak5gs3sxrecqhoufc5e45edior7mqd[.]onion` | 2026-01-23 to 2026-03-30 | Historical / Inactive (25 observed victim disclosures) |
| Historical DLS Mirror | `shinypogk4jjniry5qi7247tznop6mxdrdte2k6pdu5cyo43vdzmrwid[.]onion` | 2025-10-03 to 2025-10-08 | Historical / Inactive (41 observed victim disclosures) |
| Historical DLS Mirror | `breachforums[.]hn` | 2025-10-06 to 2025-10-06 | Historical / Inactive (3 observed victim disclosures) |

### 4. Extortion Lifecycle & Pressure Tactics

ShinyHunters implements a rigorous multifaceted extortion lifecycle designed to dismantle corporate resilience through aggressive social pressure and strict operational milestones:

```text
[Initial Access & Cloud Infiltration]
 │
 ▼
 [Mass Data Exfiltration] ────► [Proof Staging]
 │
 ▼
[Private Notice & Negotiation Portal]
 ├── Strict Countdown (Typically 72 Hours)
 └── Per-Victim roomID Authorization
 │
 ▼
 [Multifaceted Escalation Wave]
 ├── Public Leaks via Tor DLS Mirrors
 ├── Portal Defacements (e.g., Enterprise Login Portals)
 └── Direct Executive Vishing / Harassment
 │
 ▼
[Final Auction or Full Database Dump]
```

Intrusions typically begin with vishing, social engineering, or stolen OAuth tokens for initial access, followed by rapid data staging and exfiltration. Following exfiltration, the extortion brand initiates contact via email or phone outreach or publishes an entry on its Tor DLS, relying on a reused Tox-ID and email channels for victim negotiations.

Victims are subjected to strict countdown timers, typically enforcing 72-hour payment deadlines (with isolated collective deadlines extending up to 7 days), with ransom amounts escalating every 24 to 48 hours in the event of non-responsiveness. To establish credibility, the extortion brand publishes proof-of-compromise packages comprising file directory trees and unredacted samples of executive identity documents or customer databases.

If an enterprise fails to negotiate, ShinyHunters escalates using multifaceted extortion tactics:
* **Decentralized Public Pressure:** Releasing segmented disclosures ("pay or leak" schedules) across Tor mirrors and clearnet forums.
* **Perimeter Defacement:** Overwriting web-facing login banners or education portals with ransom notices to alert end users and force executive intervention.
* **Executive Harassment & Vishing:** Conducting direct telephone harassment and swatting threats against executives and family members to degrade institutional decision-making.

### 5. Ecosystem Overlaps

ShinyHunters originated as an elite, English-speaking cybercriminal collective closely aligned with underground hacking communities, including RaidForums and its successor BreachForums. Over subsequent operational cycles, the brand developed structural synergies with contemporary intrusion networks, notably The Com, Lapsus\$, and Scattered Spider, leading to collaborative campaigns operated under the composite moniker "Scattered Lapsus\$ Hunters".

In contrast to conventional affiliates that rent generic LockBit or Babuk builders, the brand transitioned toward operating an independent RaaS platform. This strategic shift involved building bespoke extortion tools and recruiting specialized access brokers skilled in identity infrastructure exploitation. Financially, ShinyHunters demands ransom settlements in Bitcoin (BTC) and Monero (XMR). Proceeds are laundered through nested peel chains, high-volume coin-joining services, and decentralized cross-chain bridges to obfuscate asset attribution before fiat off-ramping.

### 6. Ransomware Evolution & Cryptographic Architecture

While ShinyHunters historically functioned as an unencrypted data theft and extortion operation, its operational expansion into a full RaaS model introduced custom-built ransomware codebases, most notably the ransomware designated `ShinySp1d3r`.

#### Binary Architecture & Execution Profile
* **Development Language:** Written in Go and evolved from the Go-based HELLCAT ransomware codebase (sharing HCWIN library modules), rather than recycled leaked builders such as Babuk, Conti, or LockBit.
* **Target Platforms:** Cross-platform deployment featuring distinct PE32/PE64 Windows binaries, standalone Linux ELF executables, and targeted VMware ESXi versions.
* **Execution Mutexes:** Enforces single-instance execution per host by dynamically generating a mutex name derived from the machine's hostname or `USERNAME` environment variable.
* **Concurrency & Threading:** Implements an asynchronous worker pool model utilizing native I/O completion ports (Windows) or POSIX pthreads (Linux) to parallelize cryptographic operations across local drives and network shares.
* **Command-Line Interface (CLI):** Supports granular operational arguments:
* `-p <dir>` (alongside `-l, --local-files` and `-net`): Designates specific target directories and local or network storage volumes.
* `--fast`: Initiates an intermittent/lightweight encryption mode optimized for speed.
* `--skip-shares`: Suppresses network enumeration during stealth execution.
* `--kill-svcs`: Terminates target database and security processes prior to disk locking.

#### Cryptographic Schemes & Intermittent Locking
* **Hybrid Cryptographic Primitives:** Utilizes a hybrid encryption scheme combining ChaCha20 for file encryption with RSA-2048 asymmetric key protection.
* **Intermittent Encryption Thresholds:** To evade endpoint detection and response (EDR) heuristic write-volume alerts, the ransomware applies partial encryption to large files (databases, virtual machine disks `.vmdk`), encrypting only the header, selected central blocks, and filesystem pointers while leaving the remaining data unchanged.
* **File Renaming & Cleanup:** Drops ransom notes and attempts self-deletion after encryption directly, on reboot, or by executing a dropped VBScript.

### 7. Initial Access & Exploitation

* **CVE-2022-21587**: Oracle E-Business Suite Bcookie component unauthenticated remote code execution vulnerability via text/plain file upload.

### 8. Observed Intrusion Tradecraft & Tooling

Intrusions affiliated with the ShinyHunters extortion brand emphasize identity compromise, cloud persistence, and third-party SaaS pivoting rather than relying on automated exploit chains.

```text
[Adversary Infrastructure]
 (microsoft-entra[.]net)
 │
 ▼ (Vishing / AiTM Phishing)
[Corporate Identity Provider (Okta / Entra ID)]
 │
 ▼ (Unauthorized MFA Enrollment)
 [Cloud Tenant Access (SaaS / CRM)]
 │
 ▼ (Data Extraction / Egress)
```

* **Voice Phishing (Vishing) & Social Engineering:** Affiliates contact corporate helpdesks via telephone, impersonating IT personnel or authorized employees, leveraging generative voice cloning to deceive operators into resetting multi-factor authentication (MFA) tokens or issuing session credentials.
* **Adversary-in-the-Middle (AiTM) Phishing:** Deploys lookalike infrastructure mimicking single sign-on (SSO) portals to capture credentials and active session cookies:
* `microsoft-entra[.]net`
* `enroll[.]azuredevice[.]cloud`
* **Enterprise Application Exploitation:** Leverages perimeter enterprise application flaws for lateral movement and remote access, including vulnerabilities in Oracle PeopleSoft and Oracle E-Business Suite via CVE-2022-21587.
* **Living-off-the-Cloud & Living-off-the-Land:** Exploits valid administrative APIs, native cloud synchronization utilities, and database management interfaces to extract records directly without dropping compiled staging malware.

### 9. Detection Opportunities & Threat Hunting Focus

#### Process Execution & Living-off-the-Land Binaries (LOLBins)

Affiliates and automated payloads execute the following command sequences during privilege escalation, defense evasion, and host locking:

```cmd
vssadmin.exe delete shadows /all /quiet
wmic shadowcopy delete
wbadmin delete catalog -quiet
bcdedit /set {default} bootstatuspolicy ignoreallfailures
bcdedit /set {default} recoveryenabled no

wevtutil cl Application
wevtutil cl System
wevtutil cl Security

net stop "vmicvss" /y
sc config "WinDefend" start= disabled
taskkill /F /IM "sqlserver.exe" /IM "oracle.exe" /IM "vmware-vmx.exe"

Get-Service -Name *SQL*, *VMware*, *Veeam* | Stop-Service -Force
Get-ChildItem -Path C:\Shares\ -Recurse | Where-Object { $_.Length -gt 100MB }
```

#### Host-Based & Memory Indicators

* **Network Indicators:** Outbound HTTPS connections to suspicious staging services (`gofile[.]io`, `api[.]mega[.]co[.]nz`) from unexpected administrative hosts or non-browser system processes.


