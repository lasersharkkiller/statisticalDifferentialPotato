#!/usr/bin/env python3
"""
Extract malicious behaviours from a Picus ArtEx detonation into the
statisticalDifferentialPotato differential-JSON schema.

Source of truth: the already-curated _ttp_profile_clean.txt (Picus harness
removed, technique tools/LOLBins only) + network_events.ndjson for egress.

Output: Targeted*DifferentialAnalysis.json files whose filenames + per-row
Item_Type route into the Build-VTFidelityIndex Phase-2 dims
(mitre-technique / registry / service / scheduled-task / module-load /
process / ip / dns). Each row carries the legacy fields the other consumers
read (Type, Baseline_Rarity_Score, Malicious_Count, Last_Seen) plus
Baseline_Count=0 (index fills goodware from Phase-1 at build time).

Run isolated:  python -I extract_picus_malicious.py <artex_dir> <out_dir> <last_seen>
"""
import sys, os, re, json, ipaddress
from collections import defaultdict, OrderedDict

artex_dir = sys.argv[1]
out_dir   = sys.argv[2]
last_seen = sys.argv[3]
os.makedirs(out_dir, exist_ok=True)

profile_path = os.path.join(artex_dir, "_ttp_profile_clean.txt")
net_path     = os.path.join(artex_dir, "network_events.ndjson")

with open(profile_path, "r", encoding="utf-8", errors="replace") as fh:
    profile = fh.read().splitlines()

# ---------------------------------------------------------------- parse profile
proc_counts = OrderedDict()      # binary -> start count
cmdlines    = defaultdict(list)  # binary -> [distinct cmdline, ...]
binaries    = []                 # (name, orig, signer)

section = None
cur_bin = None
for ln in profile:
    if ln.startswith("=== process names"):
        section = "counts"; continue
    if ln.startswith("=== DISTINCT command lines"):
        section = "cmds"; continue
    if ln.startswith("=== Named technique BINARIES"):
        section = "bins"; continue

    if section == "counts":
        m = re.match(r"\s+(\d+)\s+(\S.*)$", ln)
        if m:
            proc_counts[m.group(2).strip()] = int(m.group(1))
    elif section == "cmds":
        mh = re.match(r"##\s+(\S+)\s+\((\d+) distinct\)", ln)
        if mh:
            cur_bin = mh.group(1); continue
        if cur_bin and ln.startswith("   ") and ln.strip():
            cmdlines[cur_bin].append(ln.strip())
    elif section == "bins":
        m = re.match(r"\s*(?P<name>\S+)\s+(?:orig=(?P<orig>\S+)\s+)?signer=(?P<signer>.*)$", ln)
        if m:
            binaries.append((m.group("name"), (m.group("orig") or "").strip(),
                             (m.group("signer") or "").strip()))

all_cmds = []
for b, lst in cmdlines.items():
    for c in lst:
        all_cmds.append((b, c))

def row(item, itype, legacy_type, count=1, rarity=100.0, **extra):
    r = OrderedDict()
    r["Item_Name"] = item
    r["Type"] = legacy_type
    r["Item_Type"] = itype          # drives Build-VTFidelityIndex Phase-2 routing
    r["Baseline_Rarity_Score"] = rarity
    r["Baseline_Count"] = 0          # index fills goodware count from Phase-1
    r["Malicious_Count"] = count
    r["Last_Seen"] = last_seen
    for k, v in extra.items():
        r[k] = v
    return r

# ---------------------------------------------------------------- MITRE mapping
# (pattern on lowercased "binary ||| cmdline", technique-id, technique-name)
# Conservative: only high-confidence behaviour->technique mappings.
MAP = [
    (r"vssadmin.*delete shadows|wbadmin.*delete|bcdedit.*recoveryenabled no|win32_shadowcopy.*remove|get-ciminstance win32_shadowcopy", "T1490", "Inhibit System Recovery"),
    (r"wevtutil.*\bcl\b|clear-eventlog", "T1070.001", "Clear Windows Event Logs"),
    (r"set-mppreference.*disable|add-mppreference.*exclusionpath|disablerealtimemonitoring|stopdefender|mpcmdrun|mpdlpcmd", "T1562.001", "Impair Defenses: Disable or Modify Tools"),
    (r"netsh.*advfirewall.*(add|delete) rule|advfirewall.*set", "T1562.004", "Impair Defenses: Disable or Modify System Firewall"),
    (r"edrsilencer|edrhunt|ntdllunhooker|al-khaser|anti-analysis|checkremotedebuggerpresent|integritylevelcheck", "T1562.001", "Impair Defenses: Disable or Modify Tools"),
    (r"schtasks.*/create|register-scheduledtask|new-scheduledtask|taskschedulercom", "T1053.005", "Scheduled Task"),
    (r"\bsc(\.exe)?\b.*create|sc\.exe config|new-service", "T1543.003", "Create or Modify System Process: Windows Service"),
    (r"currentversion\\\\run|currentversion/run|\\run\b.*/v|runonce|start menu\\\\programs\\\\startup|symboliclink.*startup", "T1547.001", "Registry Run Keys / Startup Folder"),
    (r"net(1|\.exe)?\s+user\s+\S+\s+\S+\s+/add|net localgroup administrators .* /add|newlocaladmin", "T1136.001", "Create Account: Local Account"),
    (r"net(1|\.exe)?\s+(user|group|accounts)(\s|$)|net.*user /domain|adfind|get-netuser", "T1087", "Account Discovery"),
    (r"net(1|\.exe)?\s+view|nltest.*/dclist|net(1|\.exe)?\s+config server", "T1018", "Remote System Discovery"),
    (r"net(1|\.exe)?\s+share|net.*use(\s|$)|invoke-sharefinder|sharpshares|powerview", "T1135", "Network Share Discovery"),
    (r"\bwhoami\b", "T1033", "System Owner/User Discovery"),
    (r"\bsysteminfo\b|win32_bios|win32_baseboard|win32_diskdrive|win32_processor|win32_computersystem|macaddresswmi|getcomputernamew", "T1082", "System Information Discovery"),
    (r"\bipconfig\b|\broute\b|\barp\b|\bnetstat\b|win32_networkadapter|netsh.*show", "T1016", "System Network Configuration Discovery"),
    (r"\btasklist\b|get-process|win32_process", "T1057", "Process Discovery"),
    (r"securitycenter2?|antivirusproduct|crowdstrike|cylance|sentinel labs|windows defender\\\\real-time|get-mppreference", "T1518.001", "Security Software Discovery"),
    (r"certutil.*-(en|de)code|hexencoder|frombase64string|convert.*base64", "T1140", "Deobfuscate/Decode Files or Information"),
    (r"regsvr32.*/i:|regsvr32.*\.sct", "T1218.010", "System Binary Proxy Execution: Regsvr32"),
    (r"rundll32.*temp.*\.dll|rundll32.*,main|rundll32.*dllmain|rundll32.*shell32.*shellexec_rundll", "T1218.011", "System Binary Proxy Execution: Rundll32"),
    (r"mshta(\.exe)?\s+(vbscript|c:)", "T1218.005", "System Binary Proxy Execution: Mshta"),
    (r"installutil", "T1218.004", "System Binary Proxy Execution: InstallUtil"),
    (r"msxsl", "T1220", "XSL Script Processing"),
    (r"mimikatz|sharpdump|sharpminidump|procdump|lsass|shadowsteal|comsvcs", "T1003.001", "OS Credential Dumping: LSASS Memory"),
    (r"lazagne|sharpdecryptpwd|get-content.*password|cmdkey /list|vaultcmd", "T1555", "Credentials from Password Stores"),
    (r"godpotato|primarytokentheft|\bincognito\b|sharptoken|token_impersonate|getsystem", "T1134", "Access Token Manipulation"),
    (r"sharpzerologon|zerologon", "T1210", "Exploitation of Remote Services"),
    (r"timestomp|time_stomper", "T1070.006", "Indicator Removal: Timestomp"),
    (r"sdelete|\bwipe\.exe\b|\bwiper\.exe\b|self_delete|remove-item .*\.exe", "T1070.004", "Indicator Removal: File Deletion"),
    (r"encryptor|dragonforce|blackbyte|chacha|\brc4\.exe\b|data encrypted|mutex.*encrypt", "T1486", "Data Encrypted for Impact"),
    (r"portscanner|port scan", "T1046", "Network Service Discovery"),
    (r"screenshotcapture|screenshooter|chrometap", "T1113", "Screen Capture"),
    (r"getasynckeystate|keyloggersetwindowshookex|keylog", "T1056.001", "Input Capture: Keylogging"),
    (r"psexec", "T1021.002", "Remote Services: SMB/Windows Admin Shares"),
    (r"wmiexec|wmi_execute|win32_process.*create|invoke-command -computername", "T1047", "Windows Management Instrumentation"),
    (r"xmrig|miner|resource hijack", "T1496", "Resource Hijacking"),
    (r"lsa.*disablerestrictedadmin|modify.*registry", "T1112", "Modify Registry"),
    (r"vbawarnings|\.docm|\.xlsm|templates\\\\.*\.doc", "T1137", "Office Application Startup"),
    (r"\brar(\.exe)?\s+a|7za|archive", "T1560.001", "Archive Collected Data via Utility"),
    (r"forfiles.*/m \*\.|get-childitem.*-include \*\.|dir /b /s .*\.(ost|pst)", "T1083", "File and Directory Discovery"),
    (r"powershell.*(frombase64|iex|-enc|compression\.deflate|-windowstyle hidden)|wscript|cscript|\.vbs|\.js\b|jscript", "T1059", "Command and Scripting Interpreter"),
    (r"set-executionpolicy|executionpolicy.*unrestricted|bypass", "T1059.001", "PowerShell"),
    (r"takeown|icacls.*grant", "T1222", "File and Directory Permissions Modification"),
    (r"disablesecuritysettingscheck|authenticationleveloverride|zonemap|disablerestricted", "T1112", "Modify Registry"),
    (r"nslookup|\.local\b|getcurrentdomain|directoryservices", "T1018", "Remote System Discovery"),
    (r"spartacus|siofra|dll.*hijack|sideload|phantom", "T1574.001", "Hijack Execution Flow: DLL Search Order Hijacking"),
    (r"masquerading_peb|process_overwriting|hollow|ppidspoof|injectwerfault|runonceinjection|stackrumbling|dllnotificationinjection", "T1055", "Process Injection"),
]

mitre_counts = defaultdict(int)
mitre_name   = {}
for b, c in all_cmds:
    hay = (b + " ||| " + c).lower()
    for pat, tid, name in MAP:
        if re.search(pat, hay):
            mitre_counts[tid] += 1
            mitre_name[tid] = name
# also map dropped tool binary names
for name_, orig, signer in binaries:
    hay = (name_ + " " + orig).lower()
    for pat, tid, tname in MAP:
        if re.search(pat, hay):
            mitre_counts[tid] += 1
            mitre_name[tid] = tname

# ---------------------------------------------------------------- build dims
proc_rows, reg_rows, svc_rows, task_rows, mod_rows, masq_rows = [], [], [], [], [], []

for b, c in all_cmds:
    low = c.lower()
    bl  = b.lower()
    # registry writes/queries via reg.exe
    if bl.startswith("reg") or "reg.exe" in low or re.match(r"^reg(\.exe)?\b", low) or low.startswith("/c reg "):
        reg_rows.append(row(c, "registry", "Registry Key"))
        continue
    if bl.startswith("schtasks") or "scheduledtask" in low:
        task_rows.append(row(c, "scheduled-task", "Scheduled Task"))
        continue
    if bl.startswith("sc.exe") or bl == "sc":
        svc_rows.append(row(c, "service", "Windows Service"))
        continue
    if bl.startswith("rundll32") or bl.startswith("regsvr32") or "rundll32" in low or "regsvr32" in low or "loadlibrary" in low:
        mod_rows.append(row(c, "module-load", "Module Load"))
        # a rundll32/regsvr32 line is also a proxy-exec process
    proc_rows.append(row(c, "process", "Process"))

# masquerade: dropped tool whose on-disk name != its PE original name
for name_, orig, signer in binaries:
    nb = os.path.splitext(name_)[0].lower()
    ob = os.path.splitext(orig)[0].lower() if orig else ""
    if orig and nb != ob:
        item = f"{orig} executed as {name_}" + (f" (signer: {signer})" if signer else " (unsigned)")
        masq_rows.append(row(item, "process", "Masqueraded Binary",
                             Masquerade_As=name_, Original_Name=orig, Signer=signer))

mitre_rows = [row(f"{tid}: {mitre_name[tid]}", "mitre-technique", "MITRE Technique",
                  count=mitre_counts[tid])
              for tid in sorted(mitre_counts)]

# ---------------------------------------------------------------- network egress
# network_events.ndjson is the FULL capture (benign OS traffic included), so an
# external destination is only a MALICIOUS egress indicator when it is
# attributed to an attacker-controlled process: executable dropped under a
# user-writable staging path (Temp/Public/AppData/ProgramData) OR an untrusted
# code signature. A Microsoft-signed, system-pathed binary (OneDrive, MpCmdRun,
# wermgr) is NOT attributed even if Picus also dropped a copy, because its
# egress to Microsoft ranges is indistinguishable from benign sync/telemetry and
# would seed false-positive detections on legitimate IPs.
ip_rows, dns_rows = [], []
# Real attacker drop zones only. NOT the generic AppData\Local\Microsoft\<app>
# tree, which hosts legitimately-installed signed apps (OneDrive, Teams, ...).
STAGE = re.compile(r"\\(temp|users\\public|appdata\\roaming\\(local|gchrome|chrome))\\", re.I)
dests = defaultdict(int)
benign_ext = 0
if os.path.exists(net_path):
    with open(net_path, "r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            dest = o.get("destination") or {}
            d, p = dest.get("ip"), dest.get("port")
            proc = o.get("process") or {}
            pr   = proc.get("name", "")
            exe  = proc.get("executable", "") or ""
            sig  = (proc.get("code_signature") or {})
            trusted = bool(sig.get("trusted"))
            if not d:
                continue
            try:
                ipo = ipaddress.ip_address(d)
            except ValueError:
                continue
            external = not (ipo.is_private or ipo.is_loopback or ipo.is_multicast or ipo.is_link_local or ipo.is_reserved)
            if not external:
                continue
            attacker = bool(STAGE.search(exe)) or (not trusted)
            if attacker:
                dests[(d, p, pr)] += 1
            else:
                benign_ext += 1
for (d, p, pr), n in sorted(dests.items(), key=lambda x: -x[1]):
    ip_rows.append(row(f"{d}:{p}", "ip", "Network Destination", count=n, Process=pr))

# DNS lookups pulled from cmdlines (nslookup / *.local)
dns_seen = set()
for b, c in all_cmds:
    for m in re.finditer(r"nslookup\s+(\S+)|\b([a-z0-9][a-z0-9\-\.]+\.local)\b", c.lower()):
        name_ = m.group(1) or m.group(2)
        if name_ and name_ not in dns_seen:
            dns_seen.add(name_)
            dns_rows.append(row(name_, "dns", "DNS Query"))

# ---------------------------------------------------------------- hash seed
# Real SHA-256s of DROPPED attack tools, from process_events. Strict filter
# (staged under a drop zone OR untrusted signature) so we seed actual tooling,
# NOT benign renamed OS binaries (whoami/xcopy/ipconfig) that share clean MS
# hashes. This Master_Intel.csv plugs into the existing hash-based VT
# differential + submit-to-VT pipeline.
proc_path = os.path.join(artex_dir, "process_events.ndjson")
seed = OrderedDict()   # sha256 -> (name, signer, path, first_seen)
if os.path.exists(proc_path):
    with open(proc_path, "r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            proc = o.get("process") or {}
            h = ((proc.get("hash") or {}).get("sha256") or "").lower()
            if not h:
                continue
            exe = proc.get("executable", "") or ""
            sig = proc.get("code_signature") or {}
            trusted = bool(sig.get("trusted"))
            signer  = sig.get("subject_name", "") or ""
            if not (STAGE.search(exe) or (not trusted)):
                continue
            ts = (o.get("@timestamp") or last_seen)[:10]
            if h not in seed:
                seed[h] = (proc.get("name", ""), signer, exe, ts)

# ---------------------------------------------------------------- write
master_csv = os.path.join(out_dir, "Picus_ARTEX_BAS_Master_Intel.csv")
def q(x): return '"' + str(x).replace('"', '""') + '"'
with open(master_csv, "w", encoding="utf-8-sig", newline="") as fh:
    fh.write('"Date","Source","Actor","IOCType","IOCValue","Context","Link"\n')
    for h, (nm, sg, pa, ts) in seed.items():
        ctx = f"tool={nm}; signer={sg or 'unsigned'}; path={pa}"
        fh.write(f'{q(ts)},"Picus ArtEx detonation","Picus-ARTEX-BAS","SHA256",{q(h)},{q(ctx)},""\n')

files = {
    "TargetedMitreDifferentialAnalysis.json": mitre_rows,
    "TargetedProcessDifferentialAnalysis.json": proc_rows,
    "TargetedRegistryDifferentialAnalysis.json": reg_rows,
    "TargetedServiceDifferentialAnalysis.json": svc_rows,
    "TargetedScheduledTaskDifferentialAnalysis.json": task_rows,
    "TargetedModuleLoadDifferentialAnalysis.json": mod_rows,
    "TargetedMasqueradeDifferentialAnalysis.json": masq_rows,
    "TargetedIPDifferentialAnalysis.json": ip_rows,
    "TargetedDNSDifferentialAnalysis.json": dns_rows,
}
for fn, rows in files.items():
    with open(os.path.join(out_dir, fn), "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=2)

print("=== Picus ArtEx malicious-behaviour extraction ===")
print(f"  distinct command lines parsed : {len(all_cmds)}")
print(f"  dropped tool binaries          : {len(binaries)}")
print(f"  benign external dests excluded : {benign_ext} events (not attacker-attributed)")
print(f"  dropped-tool hashes (seed)     : {len(seed)}  -> Picus_ARTEX_BAS_Master_Intel.csv")
print("  --- differential rows written ---")
for fn, rows in files.items():
    print(f"    {fn:<48} {len(rows):>4}")
print("  --- MITRE techniques (by #cmdlines) ---")
for tid in sorted(mitre_counts, key=lambda t: -mitre_counts[t]):
    print(f"    {tid:<12} {mitre_counts[tid]:>3}  {mitre_name[tid]}")
