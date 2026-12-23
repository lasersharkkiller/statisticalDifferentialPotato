# RansomHub - GTI profile

Generated 2026-12-22 from Google Threat Intelligence curated collections.
Matched GTI collection **RansomHub** ($(@{id=threat-actor--ab93c5df-6074-5fbf-8c69-8cdeee6aade0; type=collection; links=; attributes=; context_attributes=}.id)), validated against name/alt_names.

| Field | Value |
|---|---|
| GTI name | RansomHub |
| Alt names |  |
| Source region |  |
| Targeted regions | US; CA; GB; BR; IT; ES; IN; AU; DE; FR; JP; PL; NL; TH; MY |
| Targeted industries | Defense; Agriculture; Automotive; Chemical; Civil society; Construction; Education; Energy; Finance; Government, Administration; Health; Hospitality; Legal; Manufacturing; News - Media |
| Motivations | @{description=; confidence=crowdsourced; value=Financial Gain; first_seen=; last_seen=} |
| First / last seen | 1705881600 / 1743379200 |
| Counters | files 13; domains 2; ips 0; urls 0; refs 9 |

## Description

*Last Updated: 2026-12-22*
*Disclaimer: This profile was automatically generated using AI from observed data leak site (DLS) telemetry, sensitive-source reporting, reports from Google Threat Intelligence Group (GTIG), and open-source reporting.*

### 1. Executive Summary

RansomHub is a prolific Ransomware-as-a-Service (RaaS) platform and extortion brand that debuted in February 2024. Operating primarily through advertisements on the Russian Anonymous Marketplace (RAMP) cybercrime forum, the operation expanded rapidly by aggressively recruiting affiliates displaced by international law enforcement disruptions of competitor brands such as ALPHV/BlackCat and LockBit. RansomHub employs a multifaceted extortion operational model, combining high-speed localized data encryption with the exfiltration of sensitive corporate records and threat of public exposure on its dedicated data leak site (DLS).

The brand implemented an affiliate-centric financial structure, initially demanding an industry-low 10% commission fee (subsequently adjusted to 15%), leaving 85% to 90% of extortion revenues directly to affiliates. A central operational differentiator of the platform is its decentralized payment handling: affiliates collect ransoms directly from victims before remitting platform cuts, eliminating the risk of core operator "exit scams." RansomHub enforces explicit geopolitical sanctuary guidelines within its operational manifesto, forbidding attacks against organizations situated within the Commonwealth of Independent States (CIS), Cuba, North Korea, and China. Ransom demands typically scale based on estimated victim revenue, ranging from several hundred thousand dollars to tens of millions of dollars. The operation maintains a broad, opportunistic global scope, heavily impacting commercial enterprises across North America, Europe, and the Asia-Pacific region.

### 2. Observed DLS Telemetry & Operational Metrics

| Metric | Value |
|:---|:---|
| Extortion Brand Name | RansomHub |
| Associated Malware Families | RANSOMHUB, RANSOMHUB.LINUX |
| Total Disclosed Victims | 754 |
| Observed DLS Window | 2024-01-22 to 2025-03-31 (435 calendar days · 237 active disclosure days, ~1.2 years) |
| Operational Cadence | ~52.7 victims / month (~12.1 victims / week) |
| Peak Activity Surge | 2025-02 with 102 disclosures (13.5% of total volume) |
| Recent Activity Trend | 88 claims in last 30 days of observed activity (ending 2025-03-31, vs 102 prior) |
| Global Breadth | 77 distinct countries impacted |
| Top Targeted Regions | United States (49.2%), Canada (4.9%), United Kingdom (4.4%), Brazil (3.7%), Italy (2.9%) |
| Top Targeted Sectors | Manufacturing (17.5%), Construction & Engineering (14.1%), Legal & Professional Services (9.7%), Retail (9.4%), Technology (9.4%) |
| Critical Infrastructure Exposure | 20.2% (152 disclosures) across Healthcare, Energy, Finance, and Government |

### 3. Data Leak Site (DLS) Infrastructure

**Total Observed DLS Domains:** 1 (sorted by observed activity window)

| Infrastructure Role | Onion / Clearnet Domain | Observed Activity Window | Operational Status & Notes |
| :--- | :--- | :--- | :--- |
| Historical Primary DLS | `ransomxifxwc5eteopdobynonjctkxxvap77yqifu2emfbecgbqdw6qd[.]onion` | 2024-01-22 to 2025-03-31 | Historical / Inactive (754 observed victim disclosures) |

### 4. Extortion Lifecycle & Pressure Tactics

RansomHub enforces multifaceted extortion through a structured progression designed to maximize psychological and operational pressure on victim executives. Upon compromising an enterprise environment, affiliates establish persistence and stage exfiltrated proprietary assets prior to initiating any file-locking actions. Stolen datasets frequently exceed hundreds of gigabytes or multiple terabytes of structured databases, operational schematics, and personnel files.

During post-compromise interactions, victims are provided with a dedicated negotiation portal accessible via Tor. Access to the portal is controlled via unique per-victim identifiers, designated as a `roomID` (or `client_id`), supplied alongside an encryption key parameter embedded in the ransom note. Within the portal, the extortion brand establishes a negotiation countdown timer—typically ranging from 72 hours to 7 days—prior to public brand exposure on the DLS.

To validate data theft without premature public release, operators publish proof-of-compromise manifests inside private chats or on the public blog, distributing complete directory tree structures in files named exfiltrated directory listings, accompanied by high-resolution image samples of sensitive identification or financial audits. If a victim ceases communication or refuses payment, RansomHub executes staged disclosures: first announcing the victim company name and estimated data size, subsequently initiating a public auction where third parties can purchase the data, and finally releasing full raw archives via direct web links or torrent distributions.

### 5. Ecosystem Overlaps

RansomHub’s rapid market penetration is intrinsically linked to the cyclic turnover of the cybercrime ecosystem. Multiple independent source code evaluations demonstrate that RansomHub represents a direct evolution of the Knight ransomware family (formerly known as Cyclops). In February 2024, the Knight operation offered its complete intellectual property and source code for sale on RAMP. RansomHub emerged immediately thereafter, deploying a payload sharing identical structural logic, command-line arguments, and unique operational functions.

In addition to codebase reuse, the operation absorbed technical talent and affiliate structures from defunct groups. Following the law enforcement takedown of LockBit and the collapse of ALPHV/BlackCat, prominent affiliate networks migrated to RansomHub. Notable overlaps involve groups that previously leveraged BlackCat and other RaaS platforms. Financial laundering workflows observed across RansomHub intrusions rely on split transactions: ransom payments deposited in Bitcoin (BTC) or Monero (XMR) into affiliate-controlled intermediary addresses are rapidly passed through privacy services, cross-chain bridges, and non-compliant instant exchanges before final liquidation.

### 6. Ransomware Evolution & Cryptographic Architecture

The core RansomHub ransomware is engineered primarily in Golang (Go), with specialized cross-platform compilations targeting Windows PE, Linux (including VMware ESXi environments via `RANSOMHUB.LINUX`), and FreeBSD across x86, x64, and ARM architectures. To inhibit static reverse engineering and binary signature generation, the operators apply Gobfuscate alongside custom packing layers.

```text
RansomHub Execution Parameters:
 -pass <KEY> Predefined execution authentication key (required to unlock payload logic)
 -path <DIRECTORY> Target specific directories or network shares for localized encryption
 -safe Reboot the endpoint into Windows Safe Mode with Networking before encryption
 -network Force network drive enumeration and SMB/SFTP remote encryption
 -silent Suppress console outputs and background worker threads
```

The ransomware implements a worker pool threading model, spinning up concurrent execution routines scaled to the victim host's logical CPU cores to accelerate disk traversal. Mutual exclusion is enforced via hardcoded or dynamically calculated mutex objects to prevent duplicate execution instances on identical endpoints.

Cryptographic operations employ a hybrid standard: the payload generates ephemeral symmetric session keys utilizing either AES-256 (in CBC/GCM modes) or ChaCha20/XChaCha20 stream ciphers to encrypt target file contents. These per-file symmetric keys are subsequently encrypted using asymmetric primitives: Curve25519 elliptic curve cryptography or standard public-key RSA algorithms. To maximize throughput on high-capacity servers and hypervisors, RansomHub employs intermittent and partial encryption routines, selectively encrypting header blocks, intermittent striping intervals, or predefined percentage thresholds (such as the first 1 MB to 5 MB) of large database and virtual machine disk files (`.vmdk`). Encrypted files are renamed by appending a pseudo-random alphanumeric string matching the identifier embedded in the dropped ransom note.

A signature capability inherited directly from the Knight codebase is the `-safe` parameter. When passed, the binary modifies the Windows Boot Configuration Data (BCD) to boot the operating system into Safe Mode with Networking, registering itself as a Safe Mode service prior to forcing an abrupt system reboot. In this environment, third-party Antivirus and Endpoint Detection and Response (EDR) agents fail to load, allowing uninterrupted file encryption.

### 7. Initial Access & Exploitation

* **CVE-2023-4966**: Citrix NetScaler ADC/Gateway sensitive information disclosure vulnerability (Citrix Bleed) allowing session hijacking.
* **CVE-2024-3400**: Palo Alto Networks PAN-OS command injection vulnerability in GlobalProtect enabling unauthenticated root execution.

### 8. Observed Intrusion Tradecraft & Tooling

RansomHub affiliates leverage diverse initial access mechanisms, heavily relying on exposed remote services, stolen credentials, and drive-by download vectors such as SocGholish / FakeUpdates. Exploitation of perimeter vulnerabilities and directory services includes:

* CVE-2024-3400 (Palo Alto Networks PAN-OS command injection)

Following initial perimeter ingress, operators deploy Python-based loaders, intermediate command-and-control frameworks, or custom reconnaissance backdoors such as `Betruger` (masquerading as `mailer.exe` or `turbomailer.exe`). Remote Monitoring and Management (RMM) utilities—such as AnyDesk, Atera, and Splashtop—are frequently established for secondary persistent access.

To bypass host activity, RansomHub affiliates leverage Bring Your Own Vulnerable Driver (BYOVD) tooling, notably `EDRKillShifter` and malicious loaders abusing legitimate signed drivers (e.g., Process Hacker, PCHunter, TDSKiller). These utilities terminate active security agents, kernel callbacks, and logging pipelines. Credential extraction is conducted utilizing tools such as LaZagne and Mimikatz, alongside targeted extraction of web browser credential stores. Data exfiltration is staged using command-line utilities including FileZilla, WinSCP, Rclone, or customized scripts redirecting structured file formats to remote Mega or SFTP servers.

### 9. Detection Opportunities & Threat Hunting Focus

#### Process Execution & Living-off-the-Land Binaries (LOLBins)

Affiliates heavily utilize native system utilities to suppress recovery options, terminate backup services, clear event logs, and manipulate boot states:

```cmd
:: Deletion of Volume Shadow Copies and system state backups
vssadmin.exe delete shadows /all /quiet
wbadmin.exe delete catalog -quiet
wbadmin.exe delete systemstatebackup
wmic.exe shadowcopy delete

:: Manipulation of Boot Configuration Data for Safe Mode persistence
bcdedit.exe /set {current} safeboot network
bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures
bcdedit.exe /set {default} recoveryenabled no

:: Disabling core security, backup, and database service definitions
sc.exe config "VSS" start= disabled
sc.exe config "WinDefend" start= disabled
net.exe stop "vmicvss" /y
net.exe stop "VSS" /y
net.exe stop "MSSQLSERVER" /y

:: Process termination of virtualization, database, and administrative tools
taskkill.exe /F /IM "sqlserver.exe"
taskkill.exe /F /IM "sqlwriter.exe"
taskkill.exe /F /IM "vmware-vmx.exe"
taskkill.exe /F /IM "veeam.exe"

:: Event log clearing to impede post-incident forensic triage
wevtutil.exe cl Security
wevtutil.exe cl System
wevtutil.exe cl Application
```

```powershell
# PowerShell Active Directory discovery and shadow removal commands
Get-ADComputer -Filter * | Select-Object Name, IPv4Address
Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete }
```

#### Host-Based & Memory Indicators

* **Ransomware Process Arguments:** Invocations of the primary executable appending the mandatory authentication flag: `-pass <KEY>`.
* **EDR Termination Artifacts:** Service creation events associated with transient vulnerable kernel drivers deployed by `EDRKillShifter` (e.g., dropped driver files mimicking system file names in `%TEMP%` or `%System32%\drivers`).
* **Appended File Extensions:** Dynamic extension strings corresponding to the unique ransom note token (e.g., `.1d7fdb`, `.rhub`, or random 6-character hex strings).
* **Ransom Note Formats:** Consistent text files dropped in every traversed directory following the pattern `README_<HEX_ID>.txt` or `How_To_Decrypt.txt`.

### 10. Ransom Note Artifacts

#### `README_93fcf1.txt` (MD5: `cf82bc43d292948f81e5c39de65eb6b8`)

```text
We are the RansomHub.

Your company Servers are locked and Data has been taken to our servers. This is serious.

Good news:
- your server system and data will be restored by our Decryption Tool;
- for now, your data is secured and safely stored on our server;
- nobody in the world is aware about the data leak from your company except you and RansomHub team;

FAQs:
Who we are?
- Normal Browser Links: hxxps://ransomxifxwc5eteopdobynonjctkxxvap77yqifu2emfbecgbqdw6qd[.]onion[.]ly/
- Tor Browser Links: hxxp://ransomxifxwc5eteopdobynonjctkxxvap77yqifu2emfbecgbqdw6qd[.]onion/

Want to go to authorities for protection?
- Seeking their help will only make the situation worse,They will try to prevent you from negotiating with us, because the negotiations will make them look incompetent,After the incident report is handed over to the government department, you will be fined <This will be a huge amount,Read more about the GDRP legislation:hxxps://en[.]wikipedia[.]org/wiki/General_Data_Protection_Regulation>,The government uses your fine to reward them.And you will not get anything, and except you and your company, the rest of the people will forget what happened!!!!!

Think you can handle it without us by decrypting your servers and data using some IT Solution from third-party "specialists"?
- they will only make significant damage to all of your data; every encrypted file will be corrupted forever. Only our Decryption Tool will make decryption guaranteed;

Think your partner IT Recovery Company will do files restoration?
- no they will not do restoration, only take 3-4 weeks for nothing; besides all of your data is on our servers and we can publish it at any time;
  as well as send the info about the data breach from your company servers to your key partners and clients, competitors, media and youtubers, etc.
  Those actions from our side towards your company will have irreversible negative consequences for your business reputation.

You don't care in any case, because you just don't want to pay?
- We will make you business stop forever by using all of our experience to make your partners, clients, employees and whoever cooperates with your company change their minds by having no choice but to stay away from your company.
  As a result, in midterm you will have to close your business.

So lets get straight to the point.

What do we offer in exchange on your payment:
- decryption and restoration of all your systems and data within 24 hours with guarantee;
- never inform anyone about the data breach out from your company;
- after data decryption and system restoration, we will delete all of your data from your servers forever;
- provide valuable advising on your company IT protection so no one can attack your again.

Now, in order to start negotiations, you need to do the following:
- install and run 'Tor Browser' from hxxps://www[.]torproject[.]org/download/
- use 'Tor Browser' open hxxp://nsj7dhckjavor4b2jnhsyyvhjgiyqmr4opv7exvro4qyskhsqa7wfuid[.]onion/
- enter your Client ID: <REDACTED_ACCESS_CODE>

There will be no bad news for your company after successful negotiations for both sides. But there will be plenty of those bad news if case of failed negotiations, so don't think about how to avoid it.
Just focus on negotiations, payment and decryption to make all of your problems solved by our specialists within 1 day after payment received: servers and data restored, everything will work good as new.

************************************************
```


