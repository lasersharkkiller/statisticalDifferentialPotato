function Build-VTFidelityIndex {
    <#
    .SYNOPSIS
        Builds the redesigned per-dimension fidelity index (Option B / orthogonal indices)
        plus the legacy flat fidelity-index.json compat shim and process-baseline.json.

    .DESCRIPTION
        Schema v2 emits:
          - fidelity-manifest.json   (NEW, eager-only, < 10 KB)
          - fidelity-<dim>.json      (one per dimension, lazy-loadable)
          - fidelity-index.json      (PRESERVED filename, flat union for backward-compat
                                      consumers without manifest support)
          - process-baseline.json    (unchanged pipeline)

        Phase 1 - VT Behavior Baseline:
          Reads EVERY behavior JSON file across all VT baseline categories
          (malicious, SignedVerified, unsignedWin, unsignedLinux, unverified, drivers)
          and routes typed indicators through Update-Index with explicit Dimension.

        Phase 2 - APT Differential Merge:
          Merges all Targeted*DifferentialAnalysis.json files.
          Merge rule: LOWEST GoodCount wins, HIGHEST MalCount wins. Dimension is
          inferred from the row context.

        Scoring (per entry in every per-dim index):
          3-axis Bayesian, corpus-normalized:
            RiskScore  = 1 - I_{0.5}(M+1, G_eff+1)  where G_eff = G * (Mtotal/Gtotal)
            PMI        = tanh( (log2((M+0.5)/(Mtotal+1)) - log2((G+0.5)/(Gtotal+1))) / 3 )
            Confidence = min(1, log10(M+G+1) / log10(p95_total[dim]+1))
            Score100   = round(RiskScore * 100, AwayFromZero)
            U          = (Score100 >= 95 AND Confidence >= 0.4)
            R          = (Score100 in [85,95) AND Confidence >= 0.4)
            VerdictPts = min(cap, round( ((RiskScore-0.5)*40 + max(0,PMI)*20) * Confidence ));
                         zero when (M+G) < 5 (minimum-evidence gate)

    .PARAMETER BaselineRoot
        Root of the offline VT baseline. Default: output-baseline.

    .PARAMETER AptRoot
        Root of the APT differential analysis folder tree. Default: apt\APTs.
        Set to "" to skip the APT merge phase.

    .PARAMETER MaxLegitNames
        Max number of legitimate product names stored per indicator. Default: 5.

    .PARAMETER SkipPhase2
        When set, the APT differential merge is skipped (useful for unit tests).

    .EXAMPLE
        Build-VTFidelityIndex
        Build-VTFidelityIndex -BaselineRoot "D:\MyBaseline" -SkipPhase2
    #>
    param(
        [string]$BaselineRoot  = "output-baseline",
        [string]$AptRoot       = "apt\APTs",
        [int]   $MaxLegitNames = 5,
        [switch]$SkipPhase2,
        # Alt-A Bayesian prior (Empirical Bayes with process-baseline volume as
        # informed beta-prior). OFF by default per bayes-research recommendation:
        # emit legacy + Alt-A scores SIDE BY SIDE so consumers can A/B without a
        # rebuild. Consumer chooses via manifest / read-time preference.
        # beta_prior = 1 + PBPriorKappa * pb(a) where pb(a) is process-baseline
        # goodware-count for the artifact value (0 if absent).
        [switch]$EnableAltAPrior,
        [ValidateRange(0.0, 1000.0)]
        [double]$PBPriorKappa  = 5.0,

        # --- Tier-0 data-integrity controls (added 2026-09-26) -------------
        # Item 1 (STAGED; default preserves legacy behavior so rebuilds stay
        # comparable). apt-master-intel holds 96,129 usable MALWARE samples --
        # VT last_analysis_stats.malicious median 46.5 with 93% at >=5
        # detections, against median 0.0 for NSRL/OT/localBaseline -- yet it
        # has always been counted as goodware, i.e. 76% of the good side is
        # malware. Set 'Malicious' to put it on the correct side, rebuild, and
        # diff the FP set with tools\Measure-FidelityFPs.ps1 -PriorRunJson.
        [ValidateSet('Goodware','Malicious')]
        [string]$AptMasterIntelRole = 'Goodware',

        # Item 3: Phase-2 rows are DERIVED from the same VT samples Phase 1
        # already counted (the Targeted*DifferentialAnalysis.json files are
        # produced from this corpus), so letting them score double-counts the
        # same evidence. They stay in the index for provenance but contribute
        # no verdict points unless this is set.
        [switch]$Phase2FeedsScoring,

        # Item 2 escape hatch: score on raw occurrence counts (legacy,
        # pre-fix behavior) instead of per-sample document frequency.
        [switch]$ScoreOnOccurrenceCounts,

        # EFFECT-SIZE GATE (staged; 0 = off, which is the current behaviour).
        # RiskScore is a posterior tail probability, i.e. it answers "is this
        # rate difference real?" - and at corpus sizes like ours nearly any
        # difference is real, so it saturates near 1.0 on features with no
        # practical discriminating power. Measured examples: cert-status
        # 'Unsigned' scores 100 with VerdictPoints 20 at a lift of 1.03x, and
        # the Windows Defender service ('windefend') takes the full 25-point cap
        # at 1.7x. Requiring a minimum lift before a feature may carry weight
        # removes ~54% of all scoring entries (44,742 -> 20,438 measured
        # 2026-09-29), including every entry in command-execution and
        # cert-status - meaning nothing in those two dimensions has real
        # discriminating power today.
        #
        # lift = (M/Mtotal) / ((G+0.5)/Gtotal); the +0.5 keeps G=0 finite.
        # Suggested starting value 2.0, NOT calibrated - pick it from the Lift
        # column that tools\Get-GoodwareCoverageGaps.ps1 reports.
        [ValidateRange(0.0, 1000.0)]
        [double]$MinLiftForVerdictPoints = 0.0,

        # EFFECT-SIZE WEIGHTING (default ON; fixes the RiskScore saturation bug).
        # RiskScore was a pure posterior tail probability P(mal_rate > good_rate):
        # a SIGNIFICANCE test. At this corpus size (M~20k, G~189k) nearly any real
        # enrichment is "significant", so RiskScore saturated to 1.0 on features
        # with no practical discriminating power - e.g. MITRE T1082 (in 63% of
        # malware but ALSO ~51% of goodware, lift ~1.2x) scored Score100=100,
        # VerdictPoints=22, poisoning the elasticPotato verdict path with FP-prone
        # features. The fix gates significance by EFFECT SIZE: RiskScore =
        # significance * E, where E = 1 - 1/lift is the malicious attributable
        # fraction (lift<=1 -> E=0; lift->inf i.e. never-in-goodware -> E->1).
        # Malware-exclusive indicators still score ~100; features common in
        # goodware no longer can. Pass -NoEffectSizeWeighting to reproduce the
        # legacy saturating RiskScore for A/B comparison.
        [switch]$NoEffectSizeWeighting,

        # PLATFORM SPLIT (default ON). Behaviour is rated against files that ran on
        # the same platform. With one shared goodware total, adding Linux goodware
        # made ordinary Windows behaviour look rare in goodware (T1059 went from 0
        # to 1 point when the router firmware was added). Pass -NoPlatformSplit to
        # reproduce the shared totals for A/B comparison.
        [switch]$NoPlatformSplit
    )

    if (-not [System.IO.Path]::IsPathRooted($BaselineRoot)) {
        $BaselineRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\$BaselineRoot"))
    }
    if ($AptRoot -and -not [System.IO.Path]::IsPathRooted($AptRoot)) {
        $AptRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\$AptRoot"))
    }
    $behRoot  = Join-Path $BaselineRoot "VirusTotal-behaviors"
    $mainRoot = Join-Path $BaselineRoot "VirusTotal-main"
    $outFile  = Join-Path $BaselineRoot "fidelity-index.json"

    if (-not (Test-Path $behRoot)) {
        Write-Error "Behavior root not found: $behRoot"
        return
    }

    Write-Host "`n[Build-VTFidelityIndex] Building schema-v2 fidelity index from $behRoot" -ForegroundColor DarkCyan
    $startTime = Get-Date

    # -----------------------------------------------------------------------
    # FLAT hashtables keyed by '$Dimension|$Value' composite strings.
    # PS5.1 nested-hashtable corruption forbids nested @{} writes from inside
    # nested functions; pipe-separated composite keys are the existing workaround.
    # -----------------------------------------------------------------------
    # Belt-and-braces OrdinalIgnoreCase: @{} defaults to case-insensitive in PS
    # but this survives a future refactor that swaps in a strongly-typed
    # Dictionary without an OrdinalIgnoreCase comparer.
    $script:_vtfi_mal   = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)   # 'dim|value' -> int malicious count
    $script:_vtfi_good  = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)   # 'dim|value' -> int goodware  count
    $script:_vtfi_legit = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)   # 'dim|value' -> List[string] legit names
    $script:_vtfi_dims  = [System.Collections.Generic.HashSet[string]]::new(
                              [System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_keys  = [System.Collections.Generic.HashSet[string]]::new(
                              [System.StringComparer]::OrdinalIgnoreCase)

    # Item 2: M/G are DOCUMENT FREQUENCY -- the number of distinct samples
    # exhibiting the feature -- not raw occurrence counts. Before this fix
    # Update-Index incremented once per array element, so mitre-technique
    # reached M=44,048 against Mtotal=19,735: rates above 1.0, and
    # Get-ArtifactScores divides M/G (observations) by Mtotal/Gtotal (samples),
    # which is dimensionally invalid. It also let a single chatty sample
    # dominate a feature, since VT caps most behavior arrays at 300 entries.
    # Raw occurrence counts are preserved as M_obs / G_obs for enrichment.
    # _vtfi_seen is cleared once per sample file in the Phase-1 walk.
    $script:_vtfi_malObs  = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_goodObs = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_seen    = [System.Collections.Generic.HashSet[string]]::new(
                                [System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_dfMode  = -not $ScoreOnOccurrenceCounts
    # Count of entries whose verdict points were zeroed by the effect-size gate.
    $script:_vtfi_liftGated = 0

    # Item 3: composite keys Phase 2 created or mutated, so the emitter can
    # flag them and withhold verdict points.
    $script:_vtfi_phase2  = [System.Collections.Generic.HashSet[string]]::new(
                                [System.StringComparer]::OrdinalIgnoreCase)

    # Process-baseline pipeline. All keyed by process-basename (lowercased at
    # write time by callers) — OrdinalIgnoreCase container per case-fix
    # convention above.
    $script:_vtfi_procG       = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_procM       = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_procSigners = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_procDirs    = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_maxLN       = $MaxLegitNames
    # Signer lists feed elasticPotato's "SIGNER MISMATCH" check, so a name gets one only
    # when the evidence is solid: enough signed copies, few unsigned ones, and not a
    # generic name shared by many publishers. Measured on 9,583 known-good .exe files
    # (list built from half, tested on the other half): false alarms fell from 27% to 6%
    # of the files checked, compared with listing every publisher seen.
    $script:_vtfi_procSignSeen       = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)  # name -> int[2] signed, unsigned
    $script:_vtfi_maxSigners         = 5
    $script:_vtfi_minSignedCopies    = 2
    $script:_vtfi_maxUnsignedPerSign = 0.25

    # Sandbox-artifact scrubber state (process-baseline D field).
    $script:_vtfi_scrubDropped = 0                 # total sandbox-artifact paths rejected
    $script:_vtfi_scrubProcs   = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)  # process-name -> drop count
    # Compile the sandbox-artifact rejection regex ONCE per build. Kept in exact lockstep with the runtime
    # consumer filter in elasticPotato\agentic\ElasticAlertAgent.psm1 ($sandboxOnlyTokens + $sandboxRx,
    # located inside the process-baseline masquerade check; grep for $sandboxOnlyTokens if the location has
    # drifted). Any pattern change here MUST be mirrored there and vice versa.
    # Patterns per spec:
    #   ^%[a-z]+%                                                     - ANY VT/sandbox env-macro token
    #                                                                   (%samplepath%, %tempfile%, %datafile%,
    #                                                                    %userprofile%, %localappdata%, %appdata%,
    #                                                                    %public%, %homepath%, %allusersprofile%,
    #                                                                    %windir%, ...) - never a real install dir
    #   ^c:\users\(user|admin|administrator|analyst|sandbox|malware)\ - known sandbox VM usernames.
    #     NOTE: 'administrator' is a real interactive user on Windows Server workloads, so this arm will
    #     scrub legitimate paths like c:\users\administrator\downloads\foo on Server. Trade-off accepted
    #     because the VT corpus is sandbox-heavy and administrator observations are almost entirely
    #     detonation-VM noise. Operators on Server-heavy corpora who want to preserve those paths would
    #     need to fork this regex (no -SandboxUsernames parameter today).
    #   ^c:\users\[^\]+\desktop($|\)                                  - ANY user's Desktop = sample staging
    #   ^c:\users\[^\]+\appdata\local\temp($|\)                       - ANY user's local Temp = sandbox scratch
    # IgnoreCase is set so the regex itself owns case-insensitivity. Callers still lowercase $dir/$kd for
    # OTHER reasons (stored D-list normalization, non-regex string comparisons downstream) - do NOT remove
    # those .ToLower() calls just because the regex tolerates mixed case.
    $script:_vtfi_sandboxArtifactRx = [regex]::new(
        '^%[a-z]+%|^c:\\users\\(user|admin|administrator|analyst|sandbox|malware)\\|^c:\\users\\[^\\]+\\desktop($|\\)|^c:\\users\\[^\\]+\\appdata\\local\\temp($|\\)',
        ([System.Text.RegularExpressions.RegexOptions]::Compiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    )

    # Reports whose reading stopped early: '<category>/<Antivirus|Other>' -> count.
    $script:_vtfi_cutShort   = @{}
    $script:_vtfi_cutShortEx = [System.Collections.Generic.List[string]]::new()

    # Corpus-wide M / G totals (incremented once per processed file)
    $script:_vtfi_Mtotal = 0
    $script:_vtfi_Gtotal = 0
    # Files that actually carry behaviour data. Most goodware reports are
    # {"data": null}; dividing sandbox-derived dims by ALL files made common
    # behaviours look rare in goodware and inflated their risk.
    $script:_vtfi_MtotalBeh = 0
    $script:_vtfi_GtotalBeh = 0
    # Files that can carry a code signature at all. Rating signatures against ALL
    # files made a valid signature look malicious once most of the goodware corpus
    # was HTML, text and ELF, which are never signed.
    $script:_vtfi_MtotalSign = 0
    $script:_vtfi_GtotalSign = 0
    $script:_vtfi_certUnknown = [System.Collections.Generic.Dictionary[string,int]]::new()
    $script:_vtfi_signDims  = @("cert-status","cert-publisher")
    $script:_vtfi_signTypes = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('peexe','pedll','pesys','neexe','msi','msp','msix','appx','cab','cat','macho'),
        [System.StringComparer]::OrdinalIgnoreCase)
    # Dims read from the main report; these keep the all-files totals, except
    # signDims, which are rated against signable files only.
    $script:_vtfi_staticDims = @("cert-status","cert-publisher","vt-tag","sigma-rule","yara-rule")
    $script:_vtfi_GoodwareSubcorpora = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)  # cat -> file count

    # Effect-size weighting state (default ON). Read inside Get-ArtifactScores so
    # the two call sites don't each need the flag threaded through. See the
    # -NoEffectSizeWeighting parameter for the full rationale.
    $script:_vtfi_effectSize = -not $NoEffectSizeWeighting

    # Platform split state. Most samples are Windows-only, so only the exceptions are
    # stored: 'dim|value' -> int[6] = malicious (linux-only, both, unknown), then the
    # same three for goodware. Windows = total - linux-only - unknown.
    # "Linux" here includes macOS and Android.
    $script:_vtfi_platSplit = -not $NoPlatformSplit
    $script:_vtfi_plat      = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_platIdx   = -1     # current sample: -1 windows-only, 0 linux-only, 1 both, 2 unknown
    $script:_vtfi_platFiles = [ordered]@{ MalWindows = 0; MalLinux = 0; MalUnknown = 0; GoodWindows = 0; GoodLinux = 0; GoodUnknown = 0 }
    $script:_vtfi_winTypes = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('peexe','pedll','pesys','neexe','mz','com','msi','msp','msix','appx','cab','cat','lnk','bat','cmd','powershell','vba','vbscript','hta','reg'),
        [System.StringComparer]::OrdinalIgnoreCase)
    $script:_vtfi_linTypes = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('elf','shell','deb','rpm','macho','dmg','pkg','android','apk'),
        [System.StringComparer]::OrdinalIgnoreCase)

    # -------------------------------------------------------------------------
    # Test-IsSandboxArtifactPath: returns $true if $Path is a VT sandbox
    # detonation-VM artifact that must not enter the process-baseline D field.
    # Preserves REAL user paths like c:\users\bob\downloads (only rejects the
    # sandbox-username set and generic Desktop/AppData\Local\Temp patterns).
    # Case-insensitive (regex owns it) - caller does not need to lowercase.
    # Paired with runtime filter in elasticPotato\agentic\ElasticAlertAgent.psm1
    # ($sandboxOnlyTokens + $sandboxRx - grep for the symbol names, not a line number).
    # -------------------------------------------------------------------------
    function Test-IsSandboxArtifactPath {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
        return $script:_vtfi_sandboxArtifactRx.IsMatch($Path)
    }

    function Update-ProcBaseline {
        param([string]$Name, [string]$FullPath, [bool]$IsMalicious, [bool]$TrustFolder)
        if (-not $Name -or $Name.Length -lt 2) { return }
        if ($IsMalicious) {
            $script:_vtfi_procM[$Name] = [int]($script:_vtfi_procM[$Name]) + 1
        } else {
            $script:_vtfi_procG[$Name] = [int]($script:_vtfi_procG[$Name]) + 1
            if ($FullPath -and $FullPath -match '\\') {
                $dir = [System.IO.Path]::GetDirectoryName($FullPath).ToLower().TrimEnd('\')
                # Reject VT sandbox-VM artifact paths BEFORE the length gate: e.g. bare '%samplepath%'
                # (len 12) would otherwise slip past. The goodware count above stands (the process WAS
                # seen in goodware) - only the untrusted directory string is dropped.
                # HOT PATH: called ~once per processes_created entry across ~500k behavior JSONs. Skip
                # the Test-IsSandboxArtifactPath wrapper (function-call overhead ~10-50us per call
                # x millions of calls) and hit the compiled regex directly. Test-IsSandboxArtifactPath
                # remains available for tests and external callers.
                if ($dir -and $script:_vtfi_sandboxArtifactRx.IsMatch($dir)) {
                    $script:_vtfi_scrubDropped++
                    $script:_vtfi_scrubProcs[$Name] = [int]($script:_vtfi_scrubProcs[$Name]) + 1
                    return
                }
                # Every folder is kept: a cut-off list makes the folders left out look like
                # masquerading (setup.exe legitimately runs from hundreds).
                if ($TrustFolder -and $dir -and $dir.Length -gt 2) {
                    $set = $script:_vtfi_procDirs[$Name]
                    if ($null -eq $set) {
                        $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                        $script:_vtfi_procDirs[$Name] = $set
                    }
                    [void]$set.Add($dir)
                }
            }
        }
    }

    # Records one known-good file called $Name: its publisher, or that it is unsigned.
    # Call it only for the file itself, never for programs it launches.
    function Update-ProcSigner {
        param([string]$Name, [string]$Signer, [bool]$IsUnsigned)
        if (-not $Signer -and -not $IsUnsigned) { return }
        $seen = $script:_vtfi_procSignSeen[$Name]
        if ($null -eq $seen) { $seen = [int[]]::new(2); $script:_vtfi_procSignSeen[$Name] = $seen }
        if ($IsUnsigned) { $seen[1]++; return }
        $seen[0]++
        $existing = $script:_vtfi_procSigners[$Name]
        $parts = @(if ($existing) { $existing -split '\|' })
        # One more than the emit limit, so the emitter can tell "exactly at the limit"
        # from "too many publishers use this name".
        if ($parts.Count -le $script:_vtfi_maxSigners -and $Signer -notin $parts) {
            $script:_vtfi_procSigners[$Name] = ($parts + $Signer) -join '|'
        }
    }

    # -----------------------------------------------------------------------
    # Update-Index: routes a (Value, Dimension) into the per-dim flat hashtables.
    # Composite key is "$Dimension|$Value" - keeps everything in single-level @{}
    # to dodge PS5.1's nested-hash corruption bug.
    # -----------------------------------------------------------------------
    function Update-Index {
        param(
            [string]$Value,
            [string]$Dimension,
            [bool]  $IsMalicious,
            [string]$LegitName
        )
        if ([string]::IsNullOrWhiteSpace($Value)) { return }
        if ([string]::IsNullOrWhiteSpace($Dimension)) { return }
        $v = $Value.Trim()
        if ($v.Length -lt 3) { return }
        $k = "$Dimension|$v"
        [void]$script:_vtfi_keys.Add($k)
        [void]$script:_vtfi_dims.Add($Dimension)
        # Occurrence counts always accumulate. M/G accumulate at most once per
        # sample while document-frequency mode is on (the default); _vtfi_seen
        # is cleared per file in the Phase-1 walk. Phase 2 writes M/G directly
        # and deliberately bypasses this path.
        $firstForSample = $script:_vtfi_seen.Add($k)
        $countIt = $firstForSample -or (-not $script:_vtfi_dfMode)
        if ($IsMalicious) {
            $script:_vtfi_malObs[$k] = [int]($script:_vtfi_malObs[$k]) + 1
            if ($countIt) { $script:_vtfi_mal[$k] = [int]($script:_vtfi_mal[$k]) + 1 }
            $slot = $script:_vtfi_platIdx
        } else {
            $script:_vtfi_goodObs[$k] = [int]($script:_vtfi_goodObs[$k]) + 1
            if ($countIt) { $script:_vtfi_good[$k] = [int]($script:_vtfi_good[$k]) + 1 }
            $slot = $script:_vtfi_platIdx + 3
            if ($LegitName) {
                if (-not $script:_vtfi_legit.ContainsKey($k)) {
                    $script:_vtfi_legit[$k] = [System.Collections.Generic.List[string]]::new()
                }
                $ln = $script:_vtfi_legit[$k]
                if ($ln.Count -lt $script:_vtfi_maxLN -and -not $ln.Contains($LegitName)) {
                    [void]$ln.Add($LegitName)
                }
            }
        }
        if ($countIt -and $script:_vtfi_platIdx -ge 0 -and $script:_vtfi_staticDims -notcontains $Dimension) {
            $pc = $script:_vtfi_plat[$k]
            if ($null -eq $pc) { $pc = [int[]]::new(6); $script:_vtfi_plat[$k] = $pc }
            $pc[$slot]++
        }
    }

    # -----------------------------------------------------------------------
    # Cert-status classifier (per signoff decision tree).
    # Input: $attr.signature_info from VT-main JSON (may be $null).
    # Output: Undetermined (not counted) or one of SignedVerified | SelfSigned | Unsigned | SignedExpired |
    #         SignedRevoked | InvalidSignature | CatalogSigned
    # Only signable files are counted; samples without main JSON are skipped.
    # -----------------------------------------------------------------------
    function Get-CertStatus {
        param($SignatureInfo)
        if (-not $SignatureInfo) { return "Unsigned" }
        $verified = "$($SignatureInfo.verified)"
        $sigs     = $SignatureInfo.signers
        $subj     = "$($SignatureInfo.subject)"
        $issuer   = "$($SignatureInfo.issuer)"
        # VT's failure texts contain words such as "trusted" and "validity", so match
        # the failures first and accept a signature only on an exact "Signed"/"Valid".
        $selfSigned = ($subj -and $issuer -and ($subj.Trim() -eq $issuer.Trim()))
        if ($verified -match '(?i)revoked') { return "SignedRevoked" }
        if ($verified -match '(?i)expired|not within its validity period') { return "SignedExpired" }
        if ($verified -match '(?i)not trusted|untrusted|could not be built') {
            if ($selfSigned) { return "SelfSigned" }
            return "InvalidSignature"
        }
        if ($verified -match '(?i)did not verify|(cannot|could not) be verified|not valid|invalid|malformed|not formatted correctly|not a cryptographic|\bbad\b|tampered|broken') { return "InvalidSignature" }
        if ($verified -match '(?i)catalog') { return "CatalogSigned" }
        if ($verified.Trim() -match '(?i)^(signed|valid|trusted)$') {
            if ($selfSigned) { return "SelfSigned" }
            return "SignedVerified"
        }
        if (-not $verified -and -not $sigs -and -not $subj) { return "Unsigned" }
        # Neither proven good nor bad (e.g. "MissingPlist" on Mac files, or signers
        # without a status): not counted, but listed in the build log.
        $txt = if ($verified) { $verified } else { '(signers but no status)' }
        $n = 0; [void]$script:_vtfi_certUnknown.TryGetValue($txt, [ref]$n)
        $script:_vtfi_certUnknown[$txt] = $n + 1
        return "Undetermined"
    }

    # -----------------------------------------------------------------------
    # Get-TrustedSigner: publisher of a validly signed file, or "". VT's
    # signature_info has no 'subject'; 'signers' is one string holding the whole
    # chain, publisher first: 'Contoso Ltd; Some CA; Some Root'.
    # -----------------------------------------------------------------------
    function Get-TrustedSigner {
        param($SignatureInfo, [string]$CertStatus)
        if (-not $SignatureInfo -or $CertStatus -notin @('SignedVerified','CatalogSigned')) { return "" }
        $first = @($SignatureInfo.signers)[0]
        if (-not $first) { return "" }
        $name = if ($first -isnot [string] -and $first.PSObject.Properties['name']) { "$($first.name)" } else { "$first" }
        return (($name -split ';')[0] -replace '[|\s]+', ' ').Trim()
    }

    # Which platform a behaviour report describes (index into the _vtfi_plat slots).
    # The file type decides where it is conclusive; scripts, archives and Java run
    # anywhere, so those go by the file and program names the sandbox recorded. (Many
    # source files were only opened with wscript.exe, which shows in the process lists.)
    function Get-SamplePlatformIndex {
        param([string]$TypeTag, $Data)
        if ($TypeTag) {
            if ($script:_vtfi_winTypes.Contains($TypeTag)) { return -1 }
            if ($script:_vtfi_linTypes.Contains($TypeTag)) { return 0 }
        }
        $w = [bool]($Data.registry_keys_opened -or $Data.registry_keys_set -or $Data.registry_keys_deleted)
        $x = $false
        foreach ($field in 'files_opened','files_written','files_deleted','files_attribute_changed','modules_loaded','processes_created','processes_terminated','processes_list','processes_tree') {
            $paths = @(if ($field -eq 'processes_tree') { $Data.processes_tree.name } else { $Data.$field })
            if (-not $w -and ($paths -match '^"?([a-z]:\\|%[a-z]+%|[^\s"/]+\.exe\b)').Count) { $w = $true }
            if (-not $x -and ($paths -match '^"?/(usr|proc|etc|bin|sbin|lib|lib64|tmp|var|dev|home|sys|run|opt|root)/').Count) { $x = $true }
            if ($w -and $x) { return 1 }
        }
        if ($w) { return -1 }
        if ($x) { return 0 }
        return 2
    }

    function Get-CertPublisher {
        param($SignatureInfo)
        if (-not $SignatureInfo) { return "" }
        $name = ""
        if ($SignatureInfo.signers) {
            $first = @($SignatureInfo.signers)[0]
            if ($first) {
                if ($first.PSObject -and $first.PSObject.Properties['name']) {
                    $name = "$($first.name)"
                } else {
                    $name = "$first"
                }
            }
        }
        if (-not $name -and $SignatureInfo.subject) {
            # Subject is a DN string like 'CN=Microsoft Corporation, O=Microsoft, C=US'.
            # Extracting just the CN= component avoids fragmenting the same publisher
            # across many keys when DN attribute order varies between samples.
            $sub = "$($SignatureInfo.subject)"
            if ($sub -match '(?i)CN\s*=\s*([^,]+)') { $name = $Matches[1] }
            else { $name = $sub }
        }
        # VT's 'signers' is one string with the whole chain ('Contoso Ltd; Some CA; Some
        # Root'). Only the first name is the publisher, and it is what a host reports.
        $name = ($name -split ';')[0]
        if (-not $name.Trim()) { return "" }
        $name = $name.ToLowerInvariant().TrimEnd(',', '.', ';', ' ').Trim()
        $name = ($name -replace '\s+', ' ')
        return $name
    }

    # -----------------------------------------------------------------------
    # Get-CommandLineTokens: shared tokenizer used by builder + consumer.
    # Extracts a small set of canonical risk tokens from a command line:
    #   - encoded-payload markers : -enc, -encodedcommand, fromBase64String
    #   - download verbs           : iwr, invoke-webrequest, downloadstring,
    #                                 invoke-restmethod, certutil-urlcache,
    #                                 bitsadmin-transfer, curl, wget
    #   - LOLBin flags             : iex, /c, /k, -nop, -noprofile, -windowstyle hidden,
    #                                 -executionpolicy bypass, regsvr32, rundll32,
    #                                 mshta, wmic, schtasks
    # Returns: distinct lower-cased token strings.
    # NOTE: copy/paste this function into the consumer module to keep tokenizer
    # output identical across builder and runtime sides.
    # -----------------------------------------------------------------------
    function Get-CommandLineTokens {
        param([string]$CommandLine)
        if ([string]::IsNullOrWhiteSpace($CommandLine)) { return @() }
        $cl = $CommandLine.ToLowerInvariant()
        $tokens = [System.Collections.Generic.HashSet[string]]::new()
        # encoded-payload markers
        if ($cl -match '\s-e(nc(odedcommand)?)?\b') { [void]$tokens.Add('cmd:enc') }
        if ($cl -match 'frombase64string')          { [void]$tokens.Add('cmd:b64decode') }
        # download verbs
        if ($cl -match '\b(iwr|invoke-webrequest)\b') { [void]$tokens.Add('cmd:dl:iwr') }
        if ($cl -match 'downloadstring|downloadfile|downloaddata') { [void]$tokens.Add('cmd:dl:net') }
        if ($cl -match '\binvoke-restmethod\b')       { [void]$tokens.Add('cmd:dl:irm') }
        if ($cl -match 'certutil.*(-urlcache|-decode|-decodehex)') { [void]$tokens.Add('cmd:lolbin:certutil-dl') }
        if ($cl -match 'bitsadmin.*/transfer')        { [void]$tokens.Add('cmd:lolbin:bitsadmin-dl') }
        if ($cl -match '\b(curl|wget)\.exe\b|\bcurl\s|\bwget\s') { [void]$tokens.Add('cmd:dl:curl') }
        # LOLBin & evasion flags
        if ($cl -match '\biex\b|invoke-expression') { [void]$tokens.Add('cmd:iex') }
        if ($cl -match '\s/c\b')                    { [void]$tokens.Add('cmd:cmd-c') }
        if ($cl -match '\s/k\b')                    { [void]$tokens.Add('cmd:cmd-k') }
        if ($cl -match '\s-nop\b|\s-noprofile\b')   { [void]$tokens.Add('cmd:ps-noprofile') }
        if ($cl -match '-w(indowstyle)?\s+hidden')  { [void]$tokens.Add('cmd:ps-hidden') }
        if ($cl -match '-ex(ecutionpolicy)?\s+bypass|-ep\s+bypass') { [void]$tokens.Add('cmd:ps-bypass') }
        if ($cl -match '\bregsvr32\.exe\b.*\/i:')  { [void]$tokens.Add('cmd:lolbin:regsvr32-scrobj') }
        if ($cl -match '\brundll32\.exe\b')        { [void]$tokens.Add('cmd:lolbin:rundll32') }
        if ($cl -match '\bmshta\.exe\b')           { [void]$tokens.Add('cmd:lolbin:mshta') }
        if ($cl -match '\bwmic\.exe\b.*process.*call.*create') { [void]$tokens.Add('cmd:lolbin:wmic-spawn') }
        if ($cl -match '\bschtasks\.exe\b.*/create') { [void]$tokens.Add('cmd:lolbin:schtasks-create') }
        return @($tokens)
    }

    # -----------------------------------------------------------------------
    # Bayesian scorer (3-axis, corpus-normalized).
    # Uses Lanczos lgamma + continued-fraction regularized incomplete beta.
    # -----------------------------------------------------------------------
    function Get-LogGamma {
        param([double]$x)
        # Lanczos approximation (g=7, n=9)
        $g = 7.0
        $c = @(
             0.99999999999980993,
           676.5203681218851,
         -1259.1392167224028,
           771.32342877765313,
          -176.61502916214059,
            12.507343278686905,
            -0.13857109526572012,
             9.9843695780195716e-6,
             1.5056327351493116e-7
        )
        if ($x -lt 0.5) {
            # reflection: lgamma(1-x) = log(pi / (sin(pi*x))) - lgamma(x)
            $pi = [Math]::PI
            return [Math]::Log($pi / [Math]::Sin($pi * $x)) - (Get-LogGamma -x (1.0 - $x))
        }
        $x = $x - 1.0
        $a = $c[0]
        $t = $x + $g + 0.5
        for ($i = 1; $i -lt 9; $i++) { $a += $c[$i] / ($x + $i) }
        return 0.5 * [Math]::Log(2.0 * [Math]::PI) + ($x + 0.5) * [Math]::Log($t) - $t + [Math]::Log($a)
    }

    function Get-BetaContinuedFraction {
        param([double]$a, [double]$b, [double]$x)
        # Lentz's method
        $maxIter = 200
        $eps     = 3.0e-7
        $fpmin   = 1.0e-30
        $qab = $a + $b
        $qap = $a + 1.0
        $qam = $a - 1.0
        $c = 1.0
        $d = 1.0 - $qab * $x / $qap
        if ([Math]::Abs($d) -lt $fpmin) { $d = $fpmin }
        $d = 1.0 / $d
        $h = $d
        for ($m = 1; $m -le $maxIter; $m++) {
            $m2 = 2 * $m
            $aa = $m * ($b - $m) * $x / (($qam + $m2) * ($a + $m2))
            $d = 1.0 + $aa * $d
            if ([Math]::Abs($d) -lt $fpmin) { $d = $fpmin }
            $c = 1.0 + $aa / $c
            if ([Math]::Abs($c) -lt $fpmin) { $c = $fpmin }
            $d = 1.0 / $d
            $h *= $d * $c
            $aa = -($a + $m) * ($qab + $m) * $x / (($a + $m2) * ($qap + $m2))
            $d = 1.0 + $aa * $d
            if ([Math]::Abs($d) -lt $fpmin) { $d = $fpmin }
            $c = 1.0 + $aa / $c
            if ([Math]::Abs($c) -lt $fpmin) { $c = $fpmin }
            $d = 1.0 / $d
            $del = $d * $c
            $h *= $del
            if ([Math]::Abs($del - 1.0) -lt $eps) { break }
        }
        return $h
    }

    function Get-RegularizedIncompleteBeta {
        param([double]$a, [double]$b, [double]$x)
        # Exact-arithmetic shortcuts
        if ($x -le 0.0) { return 0.0 }
        if ($x -ge 1.0) { return 1.0 }
        if ([Math]::Abs($a - $b) -lt 1e-12 -and [Math]::Abs($x - 0.5) -lt 1e-12) { return 0.5 }
        # Large-imbalance shortcuts (avoid CF when result is essentially 0 or 1).
        # I_x(a,b) is the Beta(a,b) CDF at x. At x=0.5:
        #   alpha >> beta  -> mass concentrated near p=1 -> CDF(0.5) ~= 0
        #   beta  >> alpha -> mass concentrated near p=0 -> CDF(0.5) ~= 1
        # (Earlier versions had these reversed; that silently zeroed every
        #  high-M / low-G entry's RiskScore. Verified by full evaluation:
        #  I_{0.5}(201, 50) = 2.44e-23  ~= 0;   I_{0.5}(50, 201) ~= 1.)
        if ($a -gt 200.0 -and $b -lt 0.5 * $a) { return 0.0 }
        if ($b -gt 200.0 -and $a -lt 0.5 * $b) { return 1.0 }
        $lbeta = (Get-LogGamma -x $a) + (Get-LogGamma -x $b) - (Get-LogGamma -x ($a + $b))
        $expArg = -$lbeta + $a * [Math]::Log($x) + $b * [Math]::Log(1.0 - $x)
        # Underflow guard: exp(-700) ~= 1e-304, below this the result rounds to 0 either way
        if ($expArg -lt -700.0) {
            # bt underflows. Decide which limit applies by which side of the mode x sits.
            # If x < mode, CDF is essentially 0; if x > mode, CDF is essentially 1.
            $mode = ($a + 1.0) / ($a + $b + 2.0)
            return $(if ($x -lt $mode) { 0.0 } else { 1.0 })
        }
        $bt = [Math]::Exp($expArg)
        if ($x -lt (($a + 1.0) / ($a + $b + 2.0))) {
            return $bt * (Get-BetaContinuedFraction -a $a -b $b -x $x) / $a
        } else {
            return 1.0 - $bt * (Get-BetaContinuedFraction -a $b -b $a -x (1.0 - $x)) / $b
        }
    }

    function Get-ArtifactScores {
        # $L is intentionally unused: L is display-only per v2 scoring signoff.
        #
        # Alt-A Bayesian upgrade: -BetaPrior (default 1.0) lets callers pass an
        # informed prior for the goodware side of the Beta posterior. Baseline
        # (Alt-A off) uses BetaPrior=1.0 and reproduces the pre-existing
        # Beta(M+1, g_eff+1) formula bit-identically. When enabled, callers
        # compute BetaPrior = 1.0 + kappa * pb(a) upstream and pass it here.
        param(
            [int]   $M,
            [int]   $G,
            [int]   $L,
            [int]   $Mtotal,
            [int]   $Gtotal,
            [double]$P95Total,
            [double]$BetaPrior = 1.0
        )
        # corpus normalization: G_eff brings goodware count onto the malware scale
        $g_eff = if ($Gtotal -gt 0) { [double]$G * ([double]$Mtotal / [double]$Gtotal) } else { [double]$G }
        $alpha = [double]$M + 1.0
        $beta  = $g_eff + $BetaPrior
        # Beta parameters must be strictly > 0 or the regularized incomplete beta
        # returns NaN/garbage. Callers can only pass non-negative BetaPrior via
        # ValidateRange on -PBPriorKappa, but g_eff can be 0 (G=0) - so beta
        # must be floored to 1.0 to guarantee a valid Beta(alpha, beta).
        if ($beta -lt 1.0) { $beta = 1.0 }
        $I = Get-RegularizedIncompleteBeta -a $alpha -b $beta -x 0.5
        # Significance: posterior tail probability that mal_rate > good_rate.
        $sig = 1.0 - $I
        if ($sig -lt 0.0) { $sig = 0.0 } elseif ($sig -gt 1.0) { $sig = 1.0 }

        # Smoothed corpus-normalized rates (shared by the effect-size and PMI axes
        # so they agree). +0.5 / +1 keeps G=0 / Gtotal=0 finite.
        $pMal  = ($M + 0.5) / ($Mtotal + 1.0)
        $pGood = ($G + 0.5) / ($Gtotal + 1.0)

        # EFFECT SIZE from corpus-normalized lift (malicious attributable fraction).
        # lift <= 1 (not enriched vs goodware) -> E = 0; lift -> inf (never seen in
        # goodware) -> E -> 1. This is what stops a statistically-significant but
        # practically-undiscriminating feature (common in BOTH corpora) saturating.
        $lift = if ($Gtotal -le 0) { 0.0 }
                elseif ($pGood -gt 0.0) { $pMal / $pGood }
                else { [double]::PositiveInfinity }
        $E = if ($lift -le 1.0) { 0.0 }
             elseif ([double]::IsInfinity($lift)) { 1.0 }
             else { 1.0 - (1.0 / $lift) }

        # Effect-size-aware risk is the verdict-bearing score. Legacy saturating
        # behaviour (risk = sig) is available via -NoEffectSizeWeighting.
        $risk = if ($script:_vtfi_effectSize) { $sig * $E } else { $sig }
        if ($risk -lt 0.0) { $risk = 0.0 } elseif ($risk -gt 1.0) { $risk = 1.0 }

        # PMI is only meaningful with a populated goodware corpus. At Gtotal=0 the
        # good-rate is a pure prior and the log-ratio is noise, so emit $null
        # rather than a misleading number (degenerate corpus; see degenerate guard).
        if ($Gtotal -le 0) {
            $pmi = $null
        } else {
            $pmiRaw = [Math]::Log($pMal, 2) - [Math]::Log($pGood, 2)
            $pmi = [Math]::Tanh($pmiRaw / 3.0)
        }

        $denom = [Math]::Log10($P95Total + 1)
        if ($denom -le 0.0) { $denom = 1.0 }
        $conf = [Math]::Log10($M + $G + 1) / $denom
        if ($conf -gt 1.0) { $conf = 1.0 } elseif ($conf -lt 0.0) { $conf = 0.0 }

        $score100 = [Math]::Round($risk * 100.0, [MidpointRounding]::AwayFromZero)
        $U = ($score100 -ge 95) -and ($conf -ge 0.4)
        $R = ($score100 -ge 85) -and ($score100 -lt 95) -and ($conf -ge 0.4)

        return [PSCustomObject]@{
            RiskScore    = [Math]::Round($risk, 6)
            Significance = [Math]::Round($sig, 6)
            EffectSize   = [Math]::Round($E, 6)
            LiftES       = $(if ([double]::IsInfinity($lift)) { -1 } else { [Math]::Round($lift, 4) })
            PMI          = $(if ($null -eq $pmi) { $null } else { [Math]::Round($pmi, 6) })
            Confidence   = [Math]::Round($conf, 6)
            Score100     = [int]$score100
            U            = $U
            R            = $R
        }
    }

    # Documented per-dim verdict caps (all idf_calibrated:false in manifest)
    $script:_vtfi_maxVP = @{
        'ip'                = 15
        'dns'               = 15
        'process'           = 20
        'file'              = 15
        'registry'          = 20
        'sigma-rule'        = 25
        'yara-rule'         = 25
        'cert-status'       = 30
        'cert-publisher'    = 25
        'mitre-technique'   = 25
        'service'           = 25
        'scheduled-task'    = 25
        'module-load'       = 15
        'command-execution' = 20
        'mutex'             = 30
        'pipe'              = 10
        'win-api'           = 30
        'vt-tag'            = 15
    }

    # Manifest usage tag per dim
    $script:_vtfi_usage = @{
        'ip'                = 'detection'
        'dns'               = 'detection'
        'process'           = 'detection'
        'file'              = 'detection'
        'registry'          = 'detection'
        'sigma-rule'        = 'detection'
        'yara-rule'         = 'detection'
        'cert-status'       = 'detection'
        'cert-publisher'    = 'detection'
        'mitre-technique'   = 'detection'
        'service'           = 'detection'
        'scheduled-task'    = 'detection'
        'module-load'       = 'detection'
        'command-execution' = 'detection'
        'mutex'             = 'enrichment'
        'pipe'              = 'enrichment'
        'win-api'           = 'enrichment'
        'vt-tag'            = 'enrichment'
    }

    # Disk layout on VirusTotal-behaviors/:
    #   malicious/          = flat, ~19629 files today, MALICIOUS
    #   NSRL/<OS>/          = per-OS subfolders (Debian-13, Ubuntu-24.04,
    #                         Windows-11, etc.), GOODWARE
    #   OT/<vendor>/        = per-OT-vendor subfolders, GOODWARE
    #   endpoints/<host>/   = per-endpoint gold-image baselines (e.g.
    #                         RHEL-8.10-TAK), GOODWARE - live IT/server images
    #                         kept out of the OT corpus (separate population)
    #   NextGenNSRL/<vendor>/ = network gear: router firmware (GL-iNet) and
    #                         vendor client software (Palo Alto, Cisco,
    #                         Fortinet, Juniper), GOODWARE
    #   localBaseline/<bucket>/ = drivers/, SignedVerified/, unsignedWin/,
    #                             unsignedLinux/, unverified/ subfolders,
    #                             GOODWARE - the legacy sub-bucket names
    #                             lived here all along
    #   apt-master-intel/<Country>/<Actor>/ or /Malware Families/<Family>/
    #                         = per-actor and per-family subfolders,
    #                           GOODWARE by design (represents observed
    #                           APT infrastructure - the 'known-shape'
    #                           side of the differential math per the
    #                           corpus-normalization design)
    #
    # Both goodware and malicious buckets NEED -Recurse now that the
    # sub-bucket organization is nested, not flat. Previous flat globs
    # returned 0 files silently and skipped the whole goodware side.
    # Item 1 (staged) -- see -AptMasterIntelRole in the param block.
    if ($AptMasterIntelRole -eq 'Malicious') {
        $malCats  = @("malicious","apt-master-intel")
        $goodCats = @("NSRL","OT","localBaseline","endpoints","NextGenNSRL")
        Write-Host "  [corpus] apt-master-intel => MALICIOUS side (-AptMasterIntelRole Malicious)" -ForegroundColor Yellow
    } else {
        $malCats  = @("malicious")
        $goodCats = @("NSRL","OT","localBaseline","apt-master-intel","endpoints","NextGenNSRL")
    }
    $allCats  = $malCats + $goodCats

    $totalFiles = 0; $totalProcessed = 0

    foreach ($cat in $allCats) {
        $catPath = Join-Path $behRoot $cat
        if (-not (Test-Path $catPath)) {
            $isGoodCat = -not ($malCats -contains $cat)
            $color = if ($isGoodCat) { 'Yellow' } else { 'DarkGray' }
            Write-Host "  [skip] $cat (not found at $catPath)" -ForegroundColor $color
            if ($isGoodCat) {
                Write-Warning "Goodware category '$cat' missing under $behRoot -- process-baseline will be starved for this bucket."
            }
            continue
        }
        $files = Get-ChildItem $catPath -Filter "*.json" -Recurse -ErrorAction SilentlyContinue
        $totalFiles += $files.Count
        $isMalicious = $malCats -contains $cat
        # apt-master-intel is malware that is counted as goodware for SCORING only (it
        # supplies most of the ordinary OS behaviour). Its folders and signers must never
        # become trusted: that listed AppData\Roaming as a normal home of svchost.exe.
        $trustSample = -not $isMalicious -and $cat -ne 'apt-master-intel'
        $processed = 0

        # Pre-cache the main-JSON index for THIS cat: one recursive Get-ChildItem
        # pass over $mainRoot/$cat, keyed by basename (sha256), for O(1) lookup
        # in the per-file loop. Replaces the per-file Get-ChildItem -Recurse
        # that was firing ~34k times for the NSRL cat alone (100% of NSRL main
        # JSONs are nested at depth 2+). Adversarial-review perf fix 2026-07-22.
        $mainCatRoot = Join-Path $mainRoot $cat
        $mainIndex   = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
        if (Test-Path $mainCatRoot) {
            Get-ChildItem -Path $mainCatRoot -Recurse -File -Filter "*.json" -ErrorAction SilentlyContinue |
                ForEach-Object { $mainIndex[$_.BaseName] = $_.FullName }
        }
        Write-Host "  Processing $cat ($($files.Count) behavior files, $($mainIndex.Count) main-JSON indexed)..." -ForegroundColor DarkGray

        foreach ($f in $files) {
            $processed++; $totalProcessed++
            # Item 2: one sample = one document. Must be cleared before any
            # Update-Index call for this file so M/G count samples.
            $script:_vtfi_seen.Clear()
            $script:_vtfi_platIdx = -1
            # Corpus totals: 1 file = 1 increment, regardless of which dims fire
            if ($isMalicious) { $script:_vtfi_Mtotal++ }
            else {
                $script:_vtfi_Gtotal++
                $script:_vtfi_GoodwareSubcorpora[$cat] = [int]($script:_vtfi_GoodwareSubcorpora[$cat]) + 1
            }
            if ($processed % 1000 -eq 0) {
                $elapsed = (Get-Date) - $startTime
                Write-Host "    ${cat}: $processed / $($files.Count) ($([Math]::Round($elapsed.TotalSeconds))s elapsed, dim-entries: $($script:_vtfi_keys.Count))" -ForegroundColor DarkGray
            }

            try {
                $raw = Get-Content $f.FullName -Raw
                $j = $raw | ConvertFrom-Json
                $d = $j.data

                # TIER-1 FIX 2026-09-28 (Shape B): two report shapes exist in the
                # corpus. Shape A puts the feature arrays directly on data.*;
                # Shape B wraps them as data = {id, type, attributes} with
                # type='file_behaviour_summary' and every feature one level
                # deeper at data.attributes.*. 6,095 reports (2,890 malicious +
                # 3,205 apt-master-intel) are Shape B, and because every
                # extractor below reads $d.<field> they contributed exactly
                # nothing. Unwrap so both shapes feed the index identically.
                if ($d -and $d.PSObject.Properties['attributes'] -and $d.attributes) {
                    $isWrapped = $true
                    if ($d.PSObject.Properties['type'] -and $d.type) {
                        $isWrapped = ("$($d.type)" -eq 'file_behaviour_summary')
                    }
                    if ($isWrapped) { $d = $d.attributes }
                }

                $hasBeh = $false
                if ($d) {
                    foreach ($prop in $d.PSObject.Properties) {
                        if ($prop.Name -ne "verdicts") {
                            if ($isMalicious) { $script:_vtfi_MtotalBeh++ } else { $script:_vtfi_GtotalBeh++ }
                            $hasBeh = $true
                            break
                        }
                    }
                }

                $legitName   = ""
                $legitSigner = ""
                $certStatus  = $null
                $certPub     = $null
                $vtTags      = @()

                # Main JSON lookup via pre-cached $mainIndex (built once per
                # cat above via one recursive pass). Falls back to the flat
                # Join-Path form for legacy behavior when the pre-cache is
                # empty (shouldn't happen in practice but is defensive).
                $mainPath = if ($mainIndex.ContainsKey($f.BaseName)) {
                    $mainIndex[$f.BaseName]
                } else {
                    Join-Path $mainRoot "$cat\$($f.BaseName).json"
                }
                $attr     = $null
                if (Test-Path $mainPath) {
                    try {
                        $mj = Get-Content $mainPath -Raw | ConvertFrom-Json
                        $attr = $mj.data.attributes
                    } catch { $attr = $null }
                }

                if ($attr) {
                    if ($attr.signature_info) {
                        $certStatus = Get-CertStatus -SignatureInfo $attr.signature_info
                        $certPub    = Get-CertPublisher -SignatureInfo $attr.signature_info
                        if ($trustSample) {
                            $legitSigner = Get-TrustedSigner -SignatureInfo $attr.signature_info -CertStatus $certStatus
                        }
                    }
                    if ($attr.meaningful_name)            { $legitName = "$($attr.meaningful_name)" }
                    elseif ($attr.names -and $attr.names.Count -gt 0) { $legitName = "$($attr.names[0])" }

                    # cert-status / cert-publisher dims (signable files only; see signTypes)
                    if (-not $certStatus) { $certStatus = "Unsigned" }
                    if ($certStatus -ne "Undetermined" -and ($attr.pe_info -or ($attr.type_tag -and $script:_vtfi_signTypes.Contains("$($attr.type_tag)")))) {
                        if ($isMalicious) { $script:_vtfi_MtotalSign++ } else { $script:_vtfi_GtotalSign++ }
                        Update-Index -Value $certStatus -Dimension "cert-status" -IsMalicious $isMalicious -LegitName $legitName
                        if ($certPub) {
                            Update-Index -Value $certPub -Dimension "cert-publisher" -IsMalicious $isMalicious -LegitName $legitName
                        }
                    }

                    # vt-tag (enrichment-only). Canonicalize to lowercase per
                    # manifest contract so 'CobaltStrike' and 'cobaltstrike'
                    # collapse to one key across historical VT tag casing drift.
                    if ($attr.tags) {
                        $attr.tags | ForEach-Object {
                            if ($_ -and "$_".Length -ge 3) {
                                $tagCanon = "$_".Trim().ToLowerInvariant()
                                Update-Index -Value $tagCanon -Dimension "vt-tag" -IsMalicious $isMalicious -LegitName $legitName
                            }
                        }
                    }
                    if ($attr.popular_threat_classification -and $attr.popular_threat_classification.popular_threat_name) {
                        $attr.popular_threat_classification.popular_threat_name | ForEach-Object {
                            $ptn = if ($_.value) { "$($_.value)" } else { "$_" }
                            if ($ptn -and $ptn.Length -ge 3) {
                                $ptnCanon = $ptn.Trim().ToLowerInvariant()
                                Update-Index -Value $ptnCanon -Dimension "vt-tag" -IsMalicious $isMalicious -LegitName $legitName
                            }
                        }
                    }

                    # sigma/yara rules contribute only when sample is malicious
                    # (matches signoff intent: rules with high hit-rate on malicious corpus = high fidelity)
                    if ($isMalicious -and $attr.sigma_analysis_results) {
                        $attr.sigma_analysis_results | ForEach-Object {
                            if ($_.rule_title) { Update-Index -Value $_.rule_title -Dimension "sigma-rule" -IsMalicious $true -LegitName "" }
                        }
                    }
                    if ($isMalicious -and $attr.crowdsourced_yara_results) {
                        $attr.crowdsourced_yara_results | ForEach-Object {
                            if ($_.rule_name) { Update-Index -Value $_.rule_name -Dimension "yara-rule" -IsMalicious $true -LegitName "" }
                        }
                    }

                    # Register sample's own filename as a known-good process (preserve legacy behavior)
                    if (-not $isMalicious -and $legitName) {
                        $pn = [System.IO.Path]::GetFileName($legitName).ToLower()
                        if ($pn -and $pn.Length -gt 2) {
                            Update-ProcBaseline -Name $pn -FullPath $legitName -IsMalicious $false -TrustFolder $trustSample
                            if ($trustSample -and ($legitSigner -or $attr.pe_info)) {
                                Update-ProcSigner -Name $pn -Signer $legitSigner -IsUnsigned ($certStatus -eq 'Unsigned')
                            }
                        }
                    }
                }
                # No main JSON -> the file type is unknown, so it says nothing about signatures.

                if ($hasBeh -and $script:_vtfi_platSplit) {
                    # Must run before the first behaviour Update-Index call below.
                    $script:_vtfi_platIdx = Get-SamplePlatformIndex -TypeTag "$($attr.type_tag)" -Data $d
                    $side = if ($isMalicious) { 'Mal' } else { 'Good' }
                    switch ($script:_vtfi_platIdx) {
                        -1 { $script:_vtfi_platFiles["${side}Windows"]++ }
                        0  { $script:_vtfi_platFiles["${side}Linux"]++ }
                        1  { $script:_vtfi_platFiles["${side}Windows"]++; $script:_vtfi_platFiles["${side}Linux"]++ }
                        2  { $script:_vtfi_platFiles["${side}Unknown"]++ }
                    }
                }

                # ----- network -----
                # IP: canonicalize via [System.Net.IPAddress] so IPv6 short/long
                # forms (fe80::1 vs fe80:0:0:0:0:0:0:1) collapse to one key and
                # IPv4-mapped addresses land on their v4 canonical form.
                if ($d.ip_traffic) {
                    $d.ip_traffic | ForEach-Object {
                        if ($_.destination_ip) {
                            $ipRaw   = "$($_.destination_ip)".Trim()
                            $ipCanon = $ipRaw
                            try { $ipCanon = [System.Net.IPAddress]::Parse($ipRaw).ToString() } catch { $ipCanon = $ipRaw }
                            Update-Index -Value $ipCanon -Dimension "ip" -IsMalicious $isMalicious -LegitName $legitName
                        }
                    }
                }
                # DNS: lowercase + trim trailing dot (root-label FQDN form) per
                # manifest contract; DNS is case-insensitive by RFC 4343.
                if ($d.dns_lookups) {
                    $d.dns_lookups | ForEach-Object {
                        if ($_.hostname) {
                            $dnsCanon = "$($_.hostname)".Trim().ToLowerInvariant().TrimEnd('.')
                            if ($dnsCanon) {
                                Update-Index -Value $dnsCanon -Dimension "dns" -IsMalicious $isMalicious -LegitName $legitName
                            }
                        }
                    }
                }

                # ----- processes -----
                if ($d.processes_created) {
                    $d.processes_created | ForEach-Object {
                        # VT processes_created is often the full command line, not a bare exe path.
                        # Feeding "C:\Windows\System32\svchost.exe -k netsvcs" whole to GetFileName
                        # yields 'svchost.exe -k netsvcs' as a bogus process name, and GetDirectoryName
                        # produces garbage residue that pollutes the D-list. Extract the executable
                        # token: prefer leading "quoted path" (handles paths with spaces like
                        # "C:\Program Files\App\foo.exe /arg"); otherwise take chars up to the first
                        # whitespace OR embedded '"' (handles mid-string quotes that abut a subsequent
                        # quoted argument, e.g. rundll32.exe" "C:\...\x.dll",#1 — stops at the middle
                        # quote instead of grabbing 'rundll32.exe"' with a trailing quote).
                        # NOTE: only .Trim() outer whitespace, NOT .Trim('"') — the leading quote is
                        # load-bearing for the ^"([^"]+)" branch on quoted paths with args.
                        $raw = "$_".Trim()
                        $exe = if ($raw -match '^"([^"]+)"')      { $Matches[1] }
                               elseif ($raw -match '^([^\s"]+)')  { $Matches[1] }
                               else { $raw }
                        # Final belt-and-braces cleanup: strip any leading/trailing quotes and
                        # whitespace that survived (e.g. fallback branch on a lone-quote input).
                        $exe = $exe.Trim().Trim('"').Trim()
                        $pn = [System.IO.Path]::GetFileName($exe)
                        if ($pn) {
                            $pnl = $pn.ToLower()
                            Update-Index        -Value $pnl -Dimension "process" -IsMalicious $isMalicious -LegitName $legitName
                            Update-ProcBaseline -Name  $pnl -FullPath $exe -IsMalicious $isMalicious -TrustFolder $trustSample
                        }
                    }
                }

                # ----- files written -----
                if ($d.files_written) {
                    $d.files_written | ForEach-Object {
                        $fn = [System.IO.Path]::GetFileName($_)
                        if ($fn -and $fn -notmatch '^\.' -and $fn.Length -gt 3) {
                            Update-Index -Value $fn.ToLower() -Dimension "file" -IsMalicious $isMalicious -LegitName $legitName
                        }
                    }
                }

                # ----- registry keys (persistence-style only) -----
                if ($d.registry_keys_set) {
                    # Entries are {key,value} objects or "key = value" strings. Keep only the
                    # key; otherwise the value is stored as (part of) the registry name.
                    $d.registry_keys_set | ForEach-Object { if ($_ -is [string]) { ($_ -split ' = ', 2)[0] } elseif ($_.key) { "$($_.key)" } } |
                        Where-Object { $_ -match "Run|RunOnce|Services|Winlogon|AppInit|Shell|Policies" } |
                        ForEach-Object {
                            $leaf = ($_ -split '\\')[-1]
                            if ($leaf -and $leaf.Length -gt 2) {
                                Update-Index -Value $leaf.ToLower() -Dimension "registry" -IsMalicious $isMalicious -LegitName $legitName
                            }
                        }
                }

                # ----- mutex (enrichment-only this PR but we still build the dim) -----
                if ($d.mutexes_created) {
                    $d.mutexes_created | Where-Object { $_ -and $_.Length -gt 4 -and $_ -notmatch '^[\w]{1,4}$' } |
                        ForEach-Object {
                            Update-Index -Value $_ -Dimension "mutex" -IsMalicious $isMalicious -LegitName $legitName
                        }
                }

                # ----- MITRE techniques (Phase-1: strip .NNN sub-technique) -----
                if ($d.mitre_attack_techniques) {
                    $d.mitre_attack_techniques | ForEach-Object {
                        $tid = "$($_.id)" -replace '\.\d+$',''
                        if ($tid -match '^T\d{4}') {
                            Update-Index -Value $tid -Dimension "mitre-technique" -IsMalicious $isMalicious -LegitName $legitName
                        }
                    }
                }

                # ----- highlighted API calls (enrichment, feature-flagged on consumer) -----
                if ($d.calls_highlighted) {
                    $d.calls_highlighted | Where-Object { $_ -and $_.Length -gt 3 } | ForEach-Object {
                        Update-Index -Value $_ -Dimension "win-api" -IsMalicious $isMalicious -LegitName $legitName
                    }
                }

                # ----- modules loaded -----
                if ($d.modules_loaded) {
                    $d.modules_loaded | ForEach-Object {
                        $dll = [System.IO.Path]::GetFileName("$_").ToLower()
                        if ($dll -match '\.dll$' -and $dll.Length -gt 4) {
                            Update-Index -Value $dll -Dimension "module-load" -IsMalicious $isMalicious -LegitName $legitName
                        }
                    }
                }

                # ----- processes injected (alias to process dim - same key space) -----
                if ($d.processes_injected) {
                    $d.processes_injected | ForEach-Object {
                        $pn = [System.IO.Path]::GetFileName("$_").ToLower()
                        if ($pn -and $pn.Length -gt 3) {
                            Update-Index -Value $pn -Dimension "process" -IsMalicious $isMalicious -LegitName $legitName
                        }
                    }
                }

                # ----- behavior_summary side-channels -----
                # TIER-1 FIX 2026-09-28: this block was unreachable dead code.
                # It gated on $d.behavior_summary with a fallback to $d.summary,
                # and NEITHER key exists in any of the 204,824 behavior reports
                # in the corpus (byte-scanned, 0 occurrences). $d IS already the
                # behaviour summary -- command_executions / services_* are direct
                # children of $d, siblings of the processes_created and
                # mutexes_created that the working dimensions read. So $bs was
                # always $null and the four extractors below never ran, which is
                # why fidelity-{service,scheduled-task,pipe,command-execution}
                # .json were all 4-byte '{}' files.
                $bs = $d
                if ($bs) {
                    # service
                    foreach ($svcProp in @('services_created','services_opened')) {
                        if ($bs.PSObject.Properties[$svcProp] -and $bs.$svcProp) {
                            $bs.$svcProp | ForEach-Object {
                                $svc = if ($_.name) { "$($_.name)" } else { "$_" }
                                if ($svc -and $svc.Length -gt 2) {
                                    Update-Index -Value $svc.ToLower() -Dimension "service" -IsMalicious $isMalicious -LegitName $legitName
                                }
                            }
                        }
                    }
                    # scheduled-task
                    if ($bs.PSObject.Properties['scheduled_tasks'] -and $bs.scheduled_tasks) {
                        $bs.scheduled_tasks | ForEach-Object {
                            $st = if ($_.name) { "$($_.name)" } elseif ($_.task_name) { "$($_.task_name)" } else { "$_" }
                            if ($st -and $st.Length -gt 2) {
                                Update-Index -Value $st.ToLower() -Dimension "scheduled-task" -IsMalicious $isMalicious -LegitName $legitName
                            }
                        }
                    }
                    # pipe
                    if ($bs.PSObject.Properties['ipc'] -and $bs.ipc -and $bs.ipc.PSObject.Properties['pipes_created']) {
                        $bs.ipc.pipes_created | ForEach-Object {
                            $pp = "$_"
                            if ($pp -and $pp.Length -gt 2) {
                                Update-Index -Value $pp -Dimension "pipe" -IsMalicious $isMalicious -LegitName $legitName
                            }
                        }
                    }
                    # command-execution (tokenized)
                    if ($bs.PSObject.Properties['command_executions'] -and $bs.command_executions) {
                        $bs.command_executions | ForEach-Object {
                            $cl = "$_"
                            $toks = Get-CommandLineTokens -CommandLine $cl
                            foreach ($t in $toks) {
                                Update-Index -Value $t -Dimension "command-execution" -IsMalicious $isMalicious -LegitName $legitName
                            }
                        }
                    }
                }

                # High-severity behavior signatures (legacy fold-in -> mitre-technique-adjacent;
                # keep them in win-api dim for now to preserve enrichment value w/o new dim).
                # Note: the win-api dim therefore holds TWO disjoint token namespaces -
                # raw API names ('CreateRemoteThread') and 'sig:<signature_name>' tokens
                # ('sig:Code Injection'). They share a key namespace but never collide
                # because the 'sig:' prefix is reserved. Consumers/dashboards that want
                # only raw APIs should filter on keys NOT starting with 'sig:'. Both
                # contribute zero verdict points by default (dimension_gates disables
                # win-api verdict_points; see manifest).
                # TIER-1 FIX 2026-09-28: $d.signatures exists in exactly ONE
                # file corpus-wide; the real VT field is signature_matches. Read
                # the correct field and keep the legacy one as a fallback so a
                # report carrying either shape still contributes.
                $sigSrc = if (-not $d) { $null }
                          elseif ($d.PSObject.Properties['signature_matches'] -and $d.signature_matches) {
                              $d.signature_matches
                          } elseif ($d.PSObject.Properties['signatures'] -and $d.signatures) {
                              $d.signatures
                          } else { $null }
                if ($sigSrc) {
                    $sigSrc | Where-Object { $_.severity -ge 7 } | ForEach-Object {
                        if ($_.name) {
                            Update-Index -Value "sig:$($_.name)" -Dimension "win-api" -IsMalicious $isMalicious -LegitName $legitName
                        }
                    }
                }

            } catch {
                # The report keeps whatever was read before the error; the rest is lost.
                # Defender/AMSI does this when a report holds a malicious command line.
                $why = if ($_.Exception.InnerException -is [System.Management.Automation.PSSecurityException]) { 'Antivirus' } else { 'Other' }
                $script:_vtfi_cutShort["$cat/$why"] = [int]$script:_vtfi_cutShort["$cat/$why"] + 1
                if ($why -eq 'Other' -and $script:_vtfi_cutShortEx.Count -lt 10) { $script:_vtfi_cutShortEx.Add("$cat/$($f.Name): $($_.Exception.Message)") }
            }
        }

        Write-Host "    $cat complete: $processed files, dim-entries now $($script:_vtfi_keys.Count)" -ForegroundColor DarkGray
    }

    # -----------------------------------------------------------------------
    # Phase 2: APT differential merge (lowest GoodCount wins; highest MalCount wins).
    # -----------------------------------------------------------------------
    if (-not $SkipPhase2 -and $AptRoot -and (Test-Path $AptRoot)) {
        Write-Host "`n  [Phase 2] Merging APT differential analysis from $AptRoot ..." -ForegroundColor DarkCyan
        $aptFiles = Get-ChildItem $AptRoot -Recurse -Filter "Targeted*DifferentialAnalysis.json" -ErrorAction SilentlyContinue
        Write-Host "    Found $($aptFiles.Count) APT differential files" -ForegroundColor DarkGray

        $aptUpdated = 0; $aptAdded = 0
        foreach ($af in $aptFiles) {
            try {
                $entries = Get-Content $af.FullName -Raw | ConvertFrom-Json
                # Infer default dimension from filename for rows that don't self-identify
                $fnLower = $af.Name.ToLower()
                # File-dim must be matched BEFORE the generic process catch-all, else
                # any 'TargetedFiles*DifferentialAnalysis.json' is silently mis-routed
                # to the 'process' dim.
                $defaultDim = if ($fnLower -match 'ip')        { 'ip' }
                              elseif ($fnLower -match 'dns|domain|host') { 'dns' }
                              elseif ($fnLower -match 'mutex') { 'mutex' }
                              elseif ($fnLower -match 'sigma') { 'sigma-rule' }
                              elseif ($fnLower -match 'yara')  { 'yara-rule' }
                              elseif ($fnLower -match 'mitre|ttp|technique') { 'mitre-technique' }
                              elseif ($fnLower -match 'registry') { 'registry' }
                              elseif ($fnLower -match 'service')  { 'service' }
                              elseif ($fnLower -match 'task|schedule') { 'scheduled-task' }
                              elseif ($fnLower -match 'cmd|command') { 'command-execution' }
                              elseif ($fnLower -match 'module|dll')  { 'module-load' }
                              elseif ($fnLower -match 'pipe')  { 'pipe' }
                              elseif ($fnLower -match 'cert')  { 'cert-publisher' }
                              elseif ($fnLower -match 'tag')   { 'vt-tag' }
                              elseif ($fnLower -match 'files?\b|written|writes?\b|dropped') { 'file' }
                              elseif ($fnLower -match 'process|exec|binary') { 'process' }
                              else  { 'process' }

                foreach ($entry in $entries) {
                    $rawKey = if ($entry.Item_Name) { "$($entry.Item_Name)".Trim() } else { $null }
                    if (-not $rawKey -or $rawKey.Length -lt 3) { continue }

                    # Per-row dim override if entry exposes a Type/Dimension hint
                    $dim = $defaultDim
                    if ($entry.PSObject.Properties['Item_Type']) {
                        $itype = "$($entry.Item_Type)".ToLower()
                        switch -Regex ($itype) {
                            '^ip'           { $dim = 'ip' }
                            'dns|domain|host' { $dim = 'dns' }
                            'mutex'         { $dim = 'mutex' }
                            'sigma'         { $dim = 'sigma-rule' }
                            'yara'          { $dim = 'yara-rule' }
                            '^t\d{4}|mitre|technique' { $dim = 'mitre-technique' }
                            'registry|reg'  { $dim = 'registry' }
                            'service'       { $dim = 'service' }
                            'task|sched'    { $dim = 'scheduled-task' }
                            'cmd|command'   { $dim = 'command-execution' }
                            'module|\.dll'  { $dim = 'module-load' }
                            'pipe'          { $dim = 'pipe' }
                            'cert'          { $dim = 'cert-publisher' }
                            'tag'           { $dim = 'vt-tag' }
                            'process|file|binary|exe' { $dim = 'process' }
                        }
                    }

                    # Normalize key (MITRE: strip sub-technique even at Phase-2)
                    $key = $rawKey
                    if ($dim -eq 'mitre-technique') { $key = $key -replace '\.\d+$','' }

                    $compKey = "$dim|$key"
                    # Distinguish missing field (default to 1) from explicit zero (keep zero).
                    $mc = if ($null -ne $entry.Malicious_Count) { [int]$entry.Malicious_Count } else { 1 }
                    $gc = if ($null -ne $entry.Baseline_Count)  { [int]$entry.Baseline_Count }  else { 0 }

                    if ($script:_vtfi_keys.Contains($compKey)) {
                        # "Lowest G wins" overwrite guarded so a Baseline_Count=0 APT row
                        # cannot clobber a legitimate goodware count for a ubiquitous
                        # process (e.g. chrome.exe phase-1 G=500 must not be overwritten
                        # by a phase-2 'this APT used chrome.exe' row with G=0). We only
                        # allow the overwrite when the new G is itself > 0 AND clearly
                        # smaller than the existing G (less than half), or when no
                        # phase-1 evidence exists yet (existing G == 0).
                        $existingG = [int]($script:_vtfi_good[$compKey])
                        $allowOverwrite = $false
                        if ($existingG -eq 0) { $allowOverwrite = ($gc -ge 0) }
                        elseif ($gc -gt 0 -and $gc -lt ($existingG * 0.5)) { $allowOverwrite = $true }
                        if ($allowOverwrite -and $gc -lt $existingG) {
                            $script:_vtfi_good[$compKey] = $gc
                            [void]$script:_vtfi_phase2.Add($compKey)
                            $aptUpdated++
                        }
                        if ($mc -gt [int]($script:_vtfi_mal[$compKey])) {
                            $script:_vtfi_mal[$compKey] = $mc
                            [void]$script:_vtfi_phase2.Add($compKey)
                        }
                    } else {
                        $script:_vtfi_mal[$compKey]  = $mc
                        $script:_vtfi_good[$compKey] = $gc
                        [void]$script:_vtfi_keys.Add($compKey)
                        [void]$script:_vtfi_dims.Add($dim)
                        [void]$script:_vtfi_phase2.Add($compKey)
                        $aptAdded++
                    }
                }
            } catch { <# skip malformed #> }
        }
        Write-Host "    APT merge complete: $aptUpdated updated (lower G), $aptAdded added" -ForegroundColor DarkGray
    } elseif ($SkipPhase2) {
        Write-Host "`n  [Phase 2] -SkipPhase2 set; APT merge skipped" -ForegroundColor DarkYellow
    } elseif ($AptRoot) {
        Write-Host "`n  [Phase 2] APT root not found at $AptRoot - skipping" -ForegroundColor DarkYellow
    }

    # Verdict points before the lift and Phase-2 gates. The minimum-evidence gate is
    # applied to the same counts that were scored.
    function Get-VerdictPoints {
        param($Scores, [int]$M, [int]$G, [int]$Cap)
        # Never seen in malware = no evidence of malice. Without this, the +0.5 smoothing
        # gives a rare goodware-only entry a lift above 1 and up to 4 points.
        if ($M -le 0 -or ($M + $G) -lt 5) { return 0 }
        $raw = (($Scores.RiskScore - 0.5) * 40.0 + [Math]::Max(0.0, $Scores.PMI) * 20.0) * $Scores.Confidence
        $pts = [int][Math]::Round($raw, [MidpointRounding]::AwayFromZero)
        return [Math]::Min($Cap, [Math]::Max(0, $pts))
    }

    # -----------------------------------------------------------------------
    # Per-dim aggregates: median_total and p95_total over each dim's (M+G) values.
    # -----------------------------------------------------------------------
    Write-Host "`n  Computing per-dim aggregates..." -ForegroundColor DarkCyan
    $script:_vtfi_dimMeta = @{}
    $dimBuckets = @{}
    foreach ($k in $script:_vtfi_keys) {
        $sep = $k.IndexOf('|')
        if ($sep -lt 0) { continue }
        $dim = $k.Substring(0, $sep)
        $tot = [int]($script:_vtfi_mal[$k]) + [int]($script:_vtfi_good[$k])
        if (-not $dimBuckets.ContainsKey($dim)) {
            $dimBuckets[$dim] = [System.Collections.Generic.List[int]]::new()
        }
        [void]$dimBuckets[$dim].Add($tot)
    }
    foreach ($dim in $dimBuckets.Keys) {
        $arr = $dimBuckets[$dim].ToArray() | Sort-Object
        $n = $arr.Count
        if ($n -eq 0) { continue }
        # True median: average of two middle values when N is even, so dashboards
        # that consume median_total see a strict median rather than the lower-mid value.
        $median = if ($n % 2 -eq 0) {
            [int]([Math]::Round((($arr[$n/2 - 1] + $arr[$n/2]) / 2.0), [MidpointRounding]::AwayFromZero))
        } else {
            $arr[[Math]::Floor($n / 2)]
        }
        $p95idx = [Math]::Min($n - 1, [Math]::Floor($n * 0.95))
        $p95    = $arr[$p95idx]
        if ($p95 -lt 1) { $p95 = 1 }
        $script:_vtfi_dimMeta[$dim] = [PSCustomObject]@{
            EntryCount   = $n
            MedianTotal  = [int]$median
            P95Total     = [int]$p95
        }
    }

    # -----------------------------------------------------------------------
    # Score every entry: per-dim files + flat compat union.
    # -----------------------------------------------------------------------
    Write-Host "`n  Scoring $($script:_vtfi_keys.Count) entries across $($script:_vtfi_dims.Count) dimensions ..." -ForegroundColor DarkCyan

    # Alt-A Bayesian prior loader. Reads process-baseline.json ONCE if
    # -EnableAltAPrior was passed. pb-lookup is a case-insensitive hashtable
    # (process/file/module basenames are lowercased at write time). Absent
    # entries yield pb=0 -> beta_prior = 1.0 -> Alt-A degrades to legacy formula.
    $script:_vtfi_pbLookup = $null
    if ($EnableAltAPrior) {
        $pbPath = Join-Path $BaselineRoot 'process-baseline.json'
        if (Test-Path $pbPath) {
            $pbObj = $null
            try {
                $pbRaw = Get-Content $pbPath -Raw
                $pbObj = $pbRaw | ConvertFrom-Json
            } catch {
                Write-Warning "[Alt-A] Failed to parse $pbPath : $($_.Exception.Message). Alt-A prior disabled for this run."
                $pbObj = $null
            }
            if ($pbObj) {
                $script:_vtfi_pbLookup = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
                $pbSkipped = 0
                foreach ($p in $pbObj.PSObject.Properties) {
                    # Per-row try/catch so a single malformed entry (missing .G,
                    # non-numeric, null value) doesn't nuke the entire pb-lookup.
                    try {
                        $gCount = 0
                        if ($p.Value -and $p.Value.PSObject.Properties['G']) { $gCount = [int]$p.Value.G }
                        if ($gCount -gt 0) { $script:_vtfi_pbLookup[$p.Name] = $gCount }
                    } catch {
                        $pbSkipped++
                    }
                }
                Write-Host "  [Alt-A] process-baseline pb-lookup loaded: $($script:_vtfi_pbLookup.get_Count()) entries with G>0 (kappa=$PBPriorKappa, skipped=$pbSkipped)" -ForegroundColor DarkGreen
                if ($pbSkipped -gt 0) {
                    Write-Warning "[Alt-A] Skipped $pbSkipped malformed process-baseline rows during pb-lookup build."
                }
            }
        } else {
            Write-Warning "[Alt-A] $pbPath not found (built by this same run at completion; use -EnableAltAPrior only on rebuilds, not first-ever builds). Alt-A prior disabled for this run."
        }
    }

    $perDim = @{}       # dim -> @{ value -> entry-object }
    $flatOut = @{}      # 'dim|value' OR legacy bare key -> entry-object (compat)
    $uniqueCount = 0; $rareCount = 0
    $altAUniqueCount = 0; $altARareCount = 0
    $Mtotal = [int]$script:_vtfi_Mtotal
    $Gtotal = [int]$script:_vtfi_Gtotal
    $MtotalBeh = [int]$script:_vtfi_MtotalBeh
    $GtotalBeh = [int]$script:_vtfi_GtotalBeh
    $MtotalSign = [int]$script:_vtfi_MtotalSign
    foreach ($e in $script:_vtfi_certUnknown.GetEnumerator()) { Write-Host "  [cert] status not counted: '$($e.Key)' in $($e.Value) files" -ForegroundColor DarkYellow }
    $GtotalSign = [int]$script:_vtfi_GtotalSign

    # DEGENERATE CORPUS GUARD: Gtotal=0 means no goodware was scanned, so every
    # entry has G=0, there is nothing to discriminate against, and RiskScore would
    # saturate every feature to ~100. An index in this state must NEVER silently
    # feed the consumer verdict path. When degenerate we: zero all VerdictPoints,
    # let Get-ArtifactScores emit PMI=$null, and (below) force
    # scoring.calibration_passed=$false + scoring.degenerate_corpus=$true so the
    # consumer refuses the new scoring path regardless of any preserved flag.
    $degenerate = ($Gtotal -le 0 -or $GtotalBeh -le 0)
    if ($degenerate) {
        Write-Warning ("DEGENERATE CORPUS: no goodware, or no goodware with behaviour data (Gtotal=$Gtotal, GtotalBeh=$GtotalBeh). Verdict points will be zeroed, " +
                       "PMI nulled, and calibration_passed forced to \$false. Populate the goodware buckets " +
                       "(NSRL / OT / localBaseline / apt-master-intel / endpoints / NextGenNSRL) under VirusTotal-behaviors\\ and rebuild.")
    }

    $platTotals = [PSCustomObject]$script:_vtfi_platFiles
    $script:_vtfi_platDiffer = 0
    if ($script:_vtfi_platSplit) {
        Write-Host ("  [platform] with behaviour data: Windows {0} malicious / {1} goodware; Linux {2} / {3}; unknown {4} / {5} (files that ran on both count in both)" -f `
            $platTotals.MalWindows, $platTotals.GoodWindows, $platTotals.MalLinux, $platTotals.GoodLinux, $platTotals.MalUnknown, $platTotals.GoodUnknown) -ForegroundColor DarkGray
    }

    foreach ($k in $script:_vtfi_keys) {
        $sep = $k.IndexOf('|')
        if ($sep -lt 0) { continue }
        $dim = $k.Substring(0, $sep)
        $val = $k.Substring($sep + 1)
        $mc  = [int]($script:_vtfi_mal[$k])
        $gc  = [int]($script:_vtfi_good[$k])
        if ($mc -eq 0 -and $gc -eq 0) { continue }
        $legit = if ($script:_vtfi_legit.ContainsKey($k)) { @($script:_vtfi_legit[$k]) } else { @() }

        $p95 = if ($script:_vtfi_dimMeta.ContainsKey($dim)) { [double]$script:_vtfi_dimMeta[$dim].P95Total } else { 1.0 }
        # Sandbox-derived dims are rated against files that have behaviour data.
        $isStatic = $script:_vtfi_staticDims -contains $dim
        $isSign   = $script:_vtfi_signDims -contains $dim
        $dimM = if ($isSign) { $MtotalSign } elseif ($isStatic) { $Mtotal } else { $MtotalBeh }
        $dimG = if ($isSign) { $GtotalSign } elseif ($isStatic) { $Gtotal } else { $GtotalBeh }
        # Platform split: rate the entry against files from its own platform. sM/sG are
        # the counts being scored; M/G below stay corpus-wide. Consumers look a value up
        # without naming a platform, so an entry seen on both gets the LOWER of two
        # scores: the platform with most of its malware, and the whole corpus. Otherwise
        # something common in good Windows software would earn points on Windows because
        # a few Linux malware files also show it. Phase 2 overwrites M/G directly, so
        # those entries, and entries seen only in files of unknown platform, keep the
        # corpus-wide totals.
        $isP2 = $script:_vtfi_phase2.Contains($k)
        $sM = $mc; $sG = $gc; $winS = $null; $linS = $null; $scores = $null
        if ($script:_vtfi_platSplit -and -not $isStatic -and -not $isP2) {
            $pc = $script:_vtfi_plat[$k]
            $wM = $mc; $wG = $gc; $xM = 0; $xG = 0
            if ($null -ne $pc) {
                $wM = $mc - $pc[0] - $pc[2]; $wG = $gc - $pc[3] - $pc[5]
                $xM = $pc[0] + $pc[1];       $xG = $pc[3] + $pc[4]
            }
            if (($wM + $wG) -gt 0 -and $platTotals.GoodWindows -gt 0) {
                $winS = Get-ArtifactScores -M $wM -G $wG -L 0 -Mtotal $platTotals.MalWindows -Gtotal $platTotals.GoodWindows -P95Total $p95
            }
            if (($xM + $xG) -gt 0 -and $platTotals.GoodLinux -gt 0) {
                $linS = Get-ArtifactScores -M $xM -G $xG -L 0 -Mtotal $platTotals.MalLinux -Gtotal $platTotals.GoodLinux -P95Total $p95
            }
            $useWin = $winS -and (-not $linS -or $wM -gt $xM -or ($wM -eq $xM -and $wG -ge $xG))
            $own = if ($useWin) { $winS } else { $linS }
            if ($own -and $winS -and $linS) {
                $all = Get-ArtifactScores -M $mc -G $gc -L 0 -Mtotal $dimM -Gtotal $dimG -P95Total $p95
                if ($all.RiskScore -lt $own.RiskScore) { $own = $null; $scores = $all }
            }
            if ($own) {
                $scores = $own
                if ($useWin) { $sM = $wM; $sG = $wG; $dimM = $platTotals.MalWindows; $dimG = $platTotals.GoodWindows }
                else         { $sM = $xM; $sG = $xG; $dimM = $platTotals.MalLinux;   $dimG = $platTotals.GoodLinux }
            }
        }
        if (-not $scores) { $scores = Get-ArtifactScores -M $sM -G $sG -L $legit.Count -Mtotal $dimM -Gtotal $dimG -P95Total $p95 }

        # Preserve legacy S (bit-identical to legacy formula)
        $legacyS = if   ($gc -eq 0)  { 100.0 }
                   elseif ($gc -le 3) {  95.0 }
                   else { [Math]::Max(30.0, 95.0 - ([Math]::Log($gc + 1, 2) * 15.0)) }
        $legacyS = [Math]::Round($legacyS, 1)

        if ($scores.U) { $uniqueCount++ }
        if ($scores.R) { $rareCount++ }

        # Alt-A Bayesian: score the same M/G with an informed beta_prior derived
        # from process-baseline volume. beta_prior = 1 + PBPriorKappa * pb(val).
        # Only fired when -EnableAltAPrior was passed AND the pb-lookup loaded.
        # Emits SIDE BY SIDE with legacy fields so consumers can A/B without a
        # rebuild. When disabled or pb=0, Alt-A degrades to legacy formula.
        $altAScores = $null
        $altAPB     = 0
        if ($script:_vtfi_pbLookup) {
            if ($script:_vtfi_pbLookup.ContainsKey($val)) { $altAPB = [int]$script:_vtfi_pbLookup[$val] }
            $betaPriorAltA = 1.0 + ($PBPriorKappa * [double]$altAPB)
            $altAScores    = Get-ArtifactScores -M $sM -G $sG -L $legit.Count -Mtotal $dimM -Gtotal $dimG -P95Total $p95 -BetaPrior $betaPriorAltA
            if ($altAScores.U) { $altAUniqueCount++ }
            if ($altAScores.R) { $altARareCount++ }
        }

        # Preliminary verdict points (consumer may override per dim flag).
        # Skipped entirely when the corpus is degenerate (Gtotal=0): there is no
        # goodware to discriminate against, PMI is $null, and no entry may carry
        # verdict weight. $vp stays 0.
        $cap = if ($script:_vtfi_maxVP.ContainsKey($dim)) { [int]$script:_vtfi_maxVP[$dim] } else { 15 }
        $vp = 0
        if ((-not $degenerate) -and $dimG -gt 0) {
            $vp = Get-VerdictPoints -Scores $scores -M $sM -G $sG -Cap $cap
        }

        # Effect size, always computed so it can be inspected even when the gate
        # is off. Additive 0.5 on G keeps never-seen-in-goodware features finite
        # instead of infinite.
        $lift = if ($dimG -gt 0 -and $dimM -gt 0) {
                    ([double]$sM / [double]$dimM) / ((([double]$sG + 0.5)) / [double]$dimG)
                } else { 0.0 }

        if ($MinLiftForVerdictPoints -gt 0.0 -and $vp -gt 0 -and $lift -lt $MinLiftForVerdictPoints) {
            $vp = 0
            $script:_vtfi_liftGated++
        }

        # Item 3: Phase-2-derived evidence is double-counted (those rows come
        # from the same VT samples Phase 1 already scored), so it earns no
        # verdict points unless -Phase2FeedsScoring. The entry is still emitted
        # with Phase2=$true so consumers keep the provenance.
        if ($isP2 -and -not $Phase2FeedsScoring) { $vp = 0 }

        $entry = [PSCustomObject]@{
            M             = $mc
            G             = $gc
            Lift          = [Math]::Round($lift, 2)
            M_obs         = [int]($script:_vtfi_malObs[$k])
            G_obs         = [int]($script:_vtfi_goodObs[$k])
            Phase2        = $isP2
            S             = $legacyS
            U             = $scores.U
            R             = $scores.R
            L             = $legit
            RiskScore     = $scores.RiskScore
            Significance  = $scores.Significance
            EffectSize    = $scores.EffectSize
            Confidence    = $scores.Confidence
            PMI           = $scores.PMI
            Score100      = $scores.Score100
            Dimension     = $dim
            VerdictPoints = $vp
        }

        # Per-platform results, only where a platform's points differ from the headline.
        # That keeps the files small: no Platforms field means they agree, or only one
        # platform was seen.
        if ($winS -and $linS -and -not $degenerate) {
            $wvp = Get-VerdictPoints -Scores $winS -M $wM -G $wG -Cap $cap
            $xvp = Get-VerdictPoints -Scores $linS -M $xM -G $xG -Cap $cap
            if ($MinLiftForVerdictPoints -gt 0.0) {
                if ($winS.LiftES -ge 0 -and $winS.LiftES -lt $MinLiftForVerdictPoints) { $wvp = 0 }
                if ($linS.LiftES -ge 0 -and $linS.LiftES -lt $MinLiftForVerdictPoints) { $xvp = 0 }
            }
            if ($wvp -ne $vp -or $xvp -ne $vp) {
                $script:_vtfi_platDiffer++
                Add-Member -InputObject $entry -MemberType NoteProperty -Name 'Platforms' -Value ([PSCustomObject]@{
                    Windows = [PSCustomObject]@{ M = $wM; G = $wG; Score100 = $winS.Score100; VerdictPoints = $wvp }
                    Linux   = [PSCustomObject]@{ M = $xM; G = $xG; Score100 = $linS.Score100; VerdictPoints = $xvp }
                })
            }
        }

        # Alt-A side-by-side emission. Consumer opts in by reading Score100_AltA
        # instead of Score100. Also emit the pb count that drove the prior so
        # calibration passes can audit which artifacts got informed priors.
        if ($altAScores) {
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'AltAPrior_Enabled' -Value $true
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'AltAPrior_Kappa'   -Value $PBPriorKappa
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'AltAPrior_PB'      -Value $altAPB
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'RiskScore_AltA'    -Value $altAScores.RiskScore
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'Confidence_AltA'   -Value $altAScores.Confidence
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'Score100_AltA'     -Value $altAScores.Score100
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'U_AltA'            -Value $altAScores.U
            Add-Member -InputObject $entry -MemberType NoteProperty -Name 'R_AltA'            -Value $altAScores.R
        }

        if (-not $perDim.ContainsKey($dim)) { $perDim[$dim] = @{} }
        $perDim[$dim][$val] = $entry

        # Compat shim: legacy flat file used bare value keys (no dim prefix).
        # On cross-dim collision (e.g. 'svchost.exe' appears in process, file, and
        # module-load dims), prefer the highest-RiskScore entry so we never
        # silently downgrade a high-fidelity detection. Consumer is encouraged
        # to migrate to the manifest-based loader to get the dim-correct entry.
        if ($flatOut.ContainsKey($val)) {
            $existing = $flatOut[$val]
            if ([double]$entry.RiskScore -gt [double]$existing.RiskScore) {
                $flatOut[$val] = $entry
            }
        } else {
            $flatOut[$val] = $entry
        }
    }

    $elapsed = (Get-Date) - $startTime

    # -----------------------------------------------------------------------
    # WRITE PHASE
    # -----------------------------------------------------------------------
    if ($MinLiftForVerdictPoints -gt 0.0) {
        Write-Host ("  Effect-size gate: lift >= {0} -> {1} entr{2} had VerdictPoints zeroed" -f `
            $MinLiftForVerdictPoints, $script:_vtfi_liftGated,
            $(if ($script:_vtfi_liftGated -eq 1) { 'y' } else { 'ies' })) -ForegroundColor Yellow
    }

    Write-Host "`n  Writing per-dimension index files ..." -ForegroundColor DarkCyan
    $indicesMeta = @()
    $blockingZero = @()
    # Iterate over the union of (all known dims from $script:_vtfi_maxVP) AND
    # $perDim.Keys. Dims with zero entries still get a file written (empty {}),
    # still appear in indices[], and still trigger the $blockingZero warning -
    # the consumer can therefore distinguish 'dim absent / build regression'
    # from 'dim present but no entries on this corpus'.
    $allKnownDims = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $script:_vtfi_maxVP.Keys) { [void]$allKnownDims.Add($d) }
    foreach ($d in $perDim.Keys)             { [void]$allKnownDims.Add($d) }
    foreach ($dim in (@($allKnownDims) | Sort-Object)) {
        $fname = "fidelity-$dim.json"
        $fpath = Join-Path $BaselineRoot $fname
        $bucket = if ($perDim.ContainsKey($dim)) { $perDim[$dim] } else { @{} }
        ([PSCustomObject]$bucket) | ConvertTo-Json -Depth 20 -Compress | Set-Content -Path $fpath -Encoding UTF8
        $entryCount = $bucket.get_Count()
        if ($entryCount -eq 0) { $blockingZero += $dim }
        $median = if ($script:_vtfi_dimMeta.ContainsKey($dim)) { [int]$script:_vtfi_dimMeta[$dim].MedianTotal } else { 0 }
        $p95v   = if ($script:_vtfi_dimMeta.ContainsKey($dim)) { [int]$script:_vtfi_dimMeta[$dim].P95Total } else { 1 }
        $cap    = if ($script:_vtfi_maxVP.ContainsKey($dim))   { [int]$script:_vtfi_maxVP[$dim] } else { 15 }
        $usage  = if ($script:_vtfi_usage.ContainsKey($dim))   { $script:_vtfi_usage[$dim] } else { 'detection' }
        $indicesMeta += [PSCustomObject]@{
            dimension          = $dim
            filename           = $fname
            file               = $fname   # also expose as 'file' so consumer/calibration probes can locate via either key
            entry_count        = $entryCount
            usage              = $usage
            median_total       = $median
            p95_total          = $p95v
            max_verdict_points = $cap
            idf_calibrated     = $false
        }
        Write-Host ("    {0,-22} {1,7} entries  (median={2}, p95={3}, cap={4}, {5})" -f $dim, $entryCount, $median, $p95v, $cap, $usage) -ForegroundColor DarkGray
    }

    # Manifest. calibration_passed contract (post adversarial review):
    #   $null            = no binding evidence yet (fresh build, or prior
    #                      calibration was phase4_status=SKIPPED, or build
    #                      signature changed and we cleared the stale flag).
    #   $false           = calibration ran end-to-end and at least one gate
    #                      FAILED. New scoring path remains DISABLED.
    #   $true            = calibration runner verified all gates AND Phase 4
    #                      ran with phase4_status='PASSED'. Only state in
    #                      which the consumer enables the new scoring path.
    # build_signature ties calibration to a specific corpus snapshot. It is a
    # SHA-256 over (Mtotal, Gtotal, per-dim entry counts sorted by dim name)
    # so two builds that produce the same corpus statistics produce the same
    # signature even if file timestamps differ. When the signature is stable
    # the builder preserves the prior calibration verdict; when it changes
    # the builder clears calibration_passed back to $null + phase4_status
    # back to 'NOT_RUN' so downstream consumers see an explicit "needs
    # re-calibration" signal rather than a silently-stale PASS.
    $dimSigParts = @($script:_vtfi_dimMeta.Keys | Sort-Object | ForEach-Object {
        $ec = if ($script:_vtfi_dimMeta[$_].PSObject.Properties['EntryCount']) {
                  [int]$script:_vtfi_dimMeta[$_].EntryCount
              } else { 0 }
        "$_=$ec"
    })
    # Scoring semantics are part of the signature: flipping effect-size weighting
    # (or hitting a degenerate corpus) changes what RiskScore MEANS, so a prior
    # calibration PASS taken against the old definition must not be preserved.
    $riskDef = if ($script:_vtfi_effectSize) { 'sig_x_es' } else { 'sig_only' }
    $sigInput = "Mtotal:$Mtotal,Gtotal:$Gtotal,MtotalBeh:$MtotalBeh,GtotalBeh:$GtotalBeh,MtotalSign:$MtotalSign,GtotalSign:$GtotalSign,plat:$(if ($script:_vtfi_platSplit) { $script:_vtfi_platFiles.Values -join '/' } else { 'off' }),risk:$riskDef,degen:$([int][bool]$degenerate)," + ($dimSigParts -join ',')
    $sha256   = [System.Security.Cryptography.SHA256]::Create()
    try {
        $sigBytes = [System.Text.Encoding]::UTF8.GetBytes($sigInput)
        $sigHash  = $sha256.ComputeHash($sigBytes)
        $buildSignature = ($sigHash | ForEach-Object { $_.ToString('x2') }) -join ''
    } finally {
        $sha256.Dispose()
    }
    $manifestPath = Join-Path $BaselineRoot "fidelity-manifest.json"

    # Dimension meta table (dim -> { max_verdict_points, usage }) so the
    # consumer can index by dim name without scanning the indices[] array.
    $dimensionMeta = @{}
    foreach ($im in $indicesMeta) {
        $dimensionMeta[$im.dimension] = [PSCustomObject]@{
            max_verdict_points = $im.max_verdict_points
            usage              = $im.usage
            entry_count        = $im.entry_count
            median_total       = $im.median_total
            p95_total          = $im.p95_total
        }
    }
    $manifest = [PSCustomObject]@{
        schema_version         = 2
        generated_utc          = (Get-Date).ToUniversalTime().ToString("o")
        build_signature        = $buildSignature
        totals                 = [PSCustomObject]@{
            Mtotal              = $Mtotal
            Gtotal              = $Gtotal
            MtotalBehaviour     = $MtotalBeh   # denominators for sandbox-derived dims
            GtotalBehaviour     = $GtotalBeh
            BehaviourByPlatform = $(if ($script:_vtfi_platSplit) { $platTotals } else { $null })
            MtotalSignable      = $MtotalSign  # denominators for cert-status / cert-publisher
            GtotalSignable      = $GtotalSign
            SignableDimensions  = $script:_vtfi_signDims
            StaticDimensions    = $script:_vtfi_staticDims
            FilesProcessed      = $totalProcessed
            GoodwareSubcorpora  = [PSCustomObject]$script:_vtfi_GoodwareSubcorpora
        }
        # Also expose under 'corpus' for downstream tooling that asks for either.
        corpus                 = [PSCustomObject]@{
            Mtotal              = $Mtotal
            Gtotal              = $Gtotal
            MtotalBehaviour     = $MtotalBeh   # denominators for sandbox-derived dims
            GtotalBehaviour     = $GtotalBeh
            BehaviourByPlatform = $(if ($script:_vtfi_platSplit) { $platTotals } else { $null })
            MtotalSignable      = $MtotalSign  # denominators for cert-status / cert-publisher
            GtotalSignable      = $GtotalSign
            SignableDimensions  = $script:_vtfi_signDims
            StaticDimensions    = $script:_vtfi_staticDims
            FilesProcessed      = $totalProcessed
            GoodwareSubcorpora  = [PSCustomObject]$script:_vtfi_GoodwareSubcorpora
        }
        indices                = $indicesMeta
        dimension_meta         = [PSCustomObject]$dimensionMeta
        scoring                = [PSCustomObject]@{
            formula                = 'corpus_normalized_beta_binomial_v2'
            prior_alpha            = 1.0
            prior_beta             = 1.0
            l_weight               = 0.0
            confidence_norm_basis  = 'per_dimension_p95'
            # RiskScore semantics. When effect_size_weighting is $true, RiskScore =
            # significance * effect_size, where significance is the Beta posterior
            # tail prob P(mal_rate > good_rate) and effect_size = 1 - 1/lift (the
            # malicious attributable fraction, 0 when lift<=1). This gates out
            # statistically-significant-but-undiscriminating features that used to
            # saturate RiskScore to 1.0. Entries also carry raw Significance and
            # EffectSize for provenance. $false restores the legacy saturating
            # RiskScore = significance (see -NoEffectSizeWeighting).
            risk_definition        = if ($script:_vtfi_effectSize) { 'significance_x_effectsize' } else { 'significance_only_legacy' }
            effect_size_weighting  = [bool]$script:_vtfi_effectSize
            # $true: behaviour dimensions are scored per platform, using the totals in
            # BehaviourByPlatform. M and G stay corpus-wide. An entry carries Platforms
            # only when a platform's points differ from the headline.
            platform_split         = [bool]$script:_vtfi_platSplit
            # $true only when Gtotal=0 (no goodware scanned). A degenerate index
            # carries no verdict weight: all VerdictPoints are 0, PMI is null, and
            # calibration_passed is forced $false below. Consumers MUST refuse the
            # verdict path when this is $true.
            degenerate_corpus      = [bool]$degenerate
            canonicalization       = [PSCustomObject]@{
                cert_publisher = 'first name of the signer chain; lowercase + collapse whitespace + trim trailing , . ; space; CN= extracted from DN subject fallback'
                cert_status    = 'TitleCase enum: SignedVerified|SelfSigned|Unsigned|SignedExpired|SignedRevoked|InvalidSignature|CatalogSigned'
                mitre          = 'parent T-code only; .NNN sub-technique stripped at insert in both phase 1 and phase 2'
                ip             = 'System.Net.IPAddress.Parse then ToString (canonical IPv6)'
                process_file_module = 'GetFileName(path).ToLower()'
                dns            = 'lowercase + trim trailing .'
            }
            dimension_gates        = [PSCustomObject]@{
                'behavior.win_api_call' = [PSCustomObject]@{
                    verdict_points_enabled = $false
                    reason                 = 'no host extractor; enrichment-only'
                }
            }
            # Contract: this field is [bool] OR $null. $null means "no binding
            # evidence" (initial state or post-corpus-drift). Builder NEVER
            # writes $true. Only the calibration runner writes $true, and
            # only after Phase 4 runs end-to-end with phase4_status='PASSED'.
            calibration_passed         = $null
            calibration_last_run       = $null
            calibration_phase4_status  = 'NOT_RUN'
            calibration_phase4_reason  = ''
            calibration_run_utc        = $null
            calibration_failed_reason  = $null
            calibration_notes          = ''
        }
        legacy_compat_flat_file = $true
    }

    # Read-then-merge calibration result: preserve prior calibration verdict
    # across rebuilds IFF build_signature is unchanged. On corpus drift, clear
    # calibration_passed back to $null and reset phase4_status to NOT_RUN so
    # callers see an explicit "needs re-calibration" signal. Always write the
    # NEW build_signature regardless.
    if (Test-Path $manifestPath) {
        try {
            $prior = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $priorSig = $null
            if ($prior.PSObject.Properties['build_signature']) { $priorSig = [string]$prior.build_signature }
            elseif ($prior.scoring -and $prior.scoring.PSObject.Properties['build_signature']) { $priorSig = [string]$prior.scoring.build_signature }
            if ($priorSig -eq $buildSignature -and $prior.scoring) {
                # Signature stable -> preserve calibration verdict + companions.
                $priorScoring = $prior.scoring
                $copyIf = {
                    param($name)
                    if ($priorScoring.PSObject.Properties[$name]) {
                        $manifest.scoring.$name = $priorScoring.$name
                    }
                }
                & $copyIf 'calibration_passed'
                & $copyIf 'calibration_last_run'
                & $copyIf 'calibration_phase4_status'
                & $copyIf 'calibration_phase4_reason'
                & $copyIf 'calibration_run_utc'
                & $copyIf 'calibration_failed_reason'
                & $copyIf 'calibration_notes'
                $priorPassedDisplay = if ($null -eq $priorScoring.calibration_passed) { 'null' } else { [string]$priorScoring.calibration_passed }
                Write-Host ("    [Build] Existing manifest matches new build_signature; preserving calibration result: calibration_passed=$priorPassedDisplay") -ForegroundColor DarkGray
            } else {
                # Signature changed or no prior scoring section -> clear stale verdict.
                $manifest.scoring.calibration_passed        = $null
                $manifest.scoring.calibration_phase4_status = 'NOT_RUN'
                if ($priorSig -and $prior.scoring -and $prior.scoring.calibration_passed -eq $true) {
                    $manifest.scoring.calibration_failed_reason = "build_signature changed since prior calibration ('$priorSig' -> '$buildSignature')"
                }
                Write-Host "    [Build] No matching prior calibration for this build; calibration_passed cleared. Run Test-FidelityIndexCalibration." -ForegroundColor Yellow
            }
        } catch {
            # Prior manifest unparseable -> treat as never-calibrated.
            Write-Host "    [Build] Prior manifest unparseable; treating as never-calibrated. Run Test-FidelityIndexCalibration." -ForegroundColor Yellow
        }
    } else {
        Write-Host "    [Build] No prior manifest at $manifestPath; calibration_passed remains null until Test-FidelityIndexCalibration runs." -ForegroundColor DarkGray
    }
    # ALWAYS write the freshly-computed build_signature into scoring so consumers
    # have a single canonical location to read it. (We also keep the top-level
    # build_signature for back-compat with older readers.)
    if (-not $manifest.scoring.PSObject.Properties['build_signature']) {
        Add-Member -InputObject $manifest.scoring -MemberType NoteProperty -Name 'build_signature' -Value $buildSignature -Force
    } else {
        $manifest.scoring.build_signature = $buildSignature
    }

    # DEGENERATE OVERRIDE (runs AFTER the calibration merge so it wins over any
    # preserved verdict). A Gtotal=0 index must never present as calibrated: force
    # calibration_passed=$false regardless of what a prior manifest carried, and
    # record why. The build_signature already encodes degen:1 so this build will
    # not match a non-degenerate prior anyway, but we force it defensively.
    if ($degenerate) {
        $manifest.scoring.calibration_passed        = $false
        $manifest.scoring.calibration_phase4_status = 'NOT_RUN'
        $manifest.scoring.calibration_failed_reason = 'degenerate corpus: Gtotal=0 (no goodware scanned); index carries no verdict weight'
        Write-Host "    [Build] DEGENERATE CORPUS (Gtotal=0): calibration_passed forced to \$false; verdict path disabled." -ForegroundColor Red
    }

    $manifest | ConvertTo-Json -Depth 20 -Compress | Set-Content -Path $manifestPath -Encoding UTF8
    Write-Host "    fidelity-manifest.json written ($([Math]::Round((Get-Item $manifestPath).Length / 1KB, 1)) KB)" -ForegroundColor Green

    # Flat compat shim (PRESERVED filename)
    ([PSCustomObject]$flatOut) | ConvertTo-Json -Depth 20 -Compress | Set-Content -Path $outFile -Encoding UTF8
    Write-Host "    fidelity-index.json (compat shim) written ($([Math]::Round((Get-Item $outFile).Length / 1MB, 2)) MB)" -ForegroundColor Green

    # Process baseline emit. Fail-loud sentinel: if procG is empty but the
    # walker DID see goodware (Gtotal > 0), that is a contradiction we must
    # surface rather than silently overwrite process-baseline.json with '{}'.
    # Prior incident (2026-07-13 18:03 build): Gtotal=132675 but on-disk
    # process-baseline.json was 4 bytes '{}'. Root cause never conclusively
    # identified; the guard below turns any future recurrence into a hard
    # abort with enough diagnostic state to root-cause it (procG.Count,
    # procM.Count, Gtotal, Mtotal). Existing tracked baseline is preserved.
    $procOutFile = Join-Path $BaselineRoot "process-baseline.json"
    $procGCount = $script:_vtfi_procG.get_Count()
    $procMCount = $script:_vtfi_procM.get_Count()
    Write-Host "`n  Building process baseline from $procGCount known-good process names..." -ForegroundColor DarkCyan
    if ($procGCount -eq 0 -and $Gtotal -gt 0) {
        Write-Warning ("process-baseline emit aborted: _vtfi_procG.Count=0 but Gtotal=$Gtotal " +
                       "(walker processed goodware but registered zero goodware process names). " +
                       "State: procM.Count=$procMCount, Mtotal=$Mtotal, scrubDropped=$($script:_vtfi_scrubDropped). " +
                       "Preserving existing $procOutFile on disk instead of overwriting with '{}'.")
        throw "process-baseline emit invariant violated: procG empty despite Gtotal>0. Refusing to overwrite $procOutFile."
    }
    $procOut = @{}; $withSigners = 0; $weakSigners = 0
    # These tables are keyed by data: .Keys/.Count return the ENTRY when a sample
    # contains a process called "keys" or "count", so use the get_ methods.
    foreach ($pn in $script:_vtfi_procG.get_Keys()) {
        $gVal = [int]($script:_vtfi_procG[$pn])
        if ($gVal -eq 0) { continue }
        $signers = @($script:_vtfi_procSigners[$pn] -split '\|' | Where-Object { $_ })
        if ($signers.Count -gt 0) {
            $seen = $script:_vtfi_procSignSeen[$pn]
            if ($signers.Count -gt $script:_vtfi_maxSigners -or $seen[0] -lt $script:_vtfi_minSignedCopies -or
                $seen[1] -gt $seen[0] * $script:_vtfi_maxUnsignedPerSign) { $signers = @(); $weakSigners++ }
            else { $withSigners++ }
        }
        $dirs    = @($script:_vtfi_procDirs[$pn] | Where-Object { $_ } | Sort-Object)
        $procOut[$pn] = [PSCustomObject]@{
            G = $gVal
            M = [int]($script:_vtfi_procM[$pn])
            S = $signers
            D = $dirs
        }
    }
    if ($procOut.get_Count() -eq 0 -and $procGCount -gt 0) {
        throw "process-baseline emit invariant violated: 0 entries built from $procGCount process names. Refusing to overwrite $procOutFile."
    }
    ([PSCustomObject]$procOut) | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path $procOutFile -Encoding UTF8
    Write-Host "    process-baseline.json written ($([Math]::Round((Get-Item $procOutFile).Length / 1MB, 2)) MB, $($procOut.get_Count()) entries)" -ForegroundColor Green
    Write-Host "    [Signers] $withSigners names have a publisher list; $weakSigners left blank (single copy, often unsigned, or more than $($script:_vtfi_maxSigners) publishers)" -ForegroundColor DarkGray
    Write-Host "    [Scrub] Dropped $($script:_vtfi_scrubDropped) sandbox-artifact paths across $($script:_vtfi_scrubProcs.get_Count()) distinct process names during build" -ForegroundColor DarkYellow

    # -----------------------------------------------------------------------
    # Final report
    # -----------------------------------------------------------------------
    Write-Host "`n  Build complete:" -ForegroundColor Green
    Write-Host "    Files processed              : $totalProcessed"
    Write-Host "    Corpus Mtotal (malicious)    : $Mtotal"
    Write-Host "    Corpus Gtotal (goodware)     : $Gtotal"
    Write-Host "    ...with behaviour data       : malicious $MtotalBeh, goodware $GtotalBeh"
    Write-Host "    Goodware subcorpora          :"
    foreach ($sc in $script:_vtfi_GoodwareSubcorpora.Keys) {
        Write-Host "      - $sc = $($script:_vtfi_GoodwareSubcorpora[$sc])"
    }
    if ($script:_vtfi_cutShort.Count -gt 0) {
        $cutAv  = [int](($script:_vtfi_cutShort.GetEnumerator() | Where-Object { $_.Key -like '*/Antivirus' } | Measure-Object Value -Sum).Sum)
        $cutAll = [int](($script:_vtfi_cutShort.Values | Measure-Object -Sum).Sum)
        Write-Host "    Reports only partly read     : $cutAll ($cutAv blocked by antivirus, $($cutAll - $cutAv) other)" -ForegroundColor Yellow
        foreach ($c in ($script:_vtfi_cutShort.Keys | Sort-Object)) { Write-Host "      - $c = $($script:_vtfi_cutShort[$c])" }
        foreach ($m in $script:_vtfi_cutShortEx) { Write-Host "        $m" -ForegroundColor DarkGray }
    } else {
        Write-Host "    Reports only partly read     : 0"
    }
    Write-Host "    Total dim entries scored     : $($script:_vtfi_keys.Count)"
    Write-Host ("    Effect-size weighting        : {0}" -f $(if ($script:_vtfi_effectSize) { 'ON (RiskScore = significance x effect_size)' } else { 'OFF (legacy saturating RiskScore)' })) -ForegroundColor $(if ($script:_vtfi_effectSize) { 'Green' } else { 'Yellow' })
    if ($degenerate) {
        Write-Host "    DEGENERATE CORPUS            : Gtotal=0 -> VerdictPoints zeroed, PMI null, calibration_passed=`$false" -ForegroundColor Red
    }
    if ($script:_vtfi_platSplit) { Write-Host "    Platforms scored differently : $($script:_vtfi_platDiffer) entries" }
    Write-Host "    Unique-to-malware (U)        : $uniqueCount"
    Write-Host "    Rare              (R)        : $rareCount"
    if ($script:_vtfi_pbLookup) {
        Write-Host "    Alt-A Unique (U_AltA)        : $altAUniqueCount    (kappa=$PBPriorKappa, pb-entries=$($script:_vtfi_pbLookup.get_Count()))" -ForegroundColor DarkGreen
        Write-Host "    Alt-A Rare   (R_AltA)        : $altARareCount" -ForegroundColor DarkGreen
    }
    Write-Host "    Build time                   : $([Math]::Round($elapsed.TotalMinutes, 1)) minutes"

    if ($blockingZero.Count -gt 0) {
        Write-Warning "BLOCKING: dimensions with zero entries: $($blockingZero -join ', ')"
    }

    # Capture Alt-A-related state BEFORE teardown so the return object reports
    # the ACTUAL pb-lookup load status, not just whether the switch was passed.
    # Distinguishes 'Alt-A ran with 0 FPs' from 'Alt-A silently disabled by a
    # failed pb-load' - both would emit AltAEnabled=true otherwise.
    $altAPBLoaded  = ($null -ne $script:_vtfi_pbLookup)
    $altAPBEntries = if ($altAPBLoaded) { $script:_vtfi_pbLookup.get_Count() } else { 0 }

    # Clean up module-scope working variables
    $script:_vtfi_mal = $null; $script:_vtfi_good = $null; $script:_vtfi_legit = $null
    $script:_vtfi_keys = $null; $script:_vtfi_dims = $null
    $script:_vtfi_procG = $null; $script:_vtfi_procM = $null
    $script:_vtfi_procSigners = $null; $script:_vtfi_procDirs = $null; $script:_vtfi_procSignSeen = $null
    $script:_vtfi_maxLN = $null
    $script:_vtfi_scrubDropped = $null; $script:_vtfi_scrubProcs = $null
    $script:_vtfi_sandboxArtifactRx = $null
    $script:_vtfi_Mtotal = $null; $script:_vtfi_Gtotal = $null
    $script:_vtfi_GoodwareSubcorpora = $null
    $script:_vtfi_dimMeta = $null
    $script:_vtfi_maxVP = $null; $script:_vtfi_usage = $null
    $script:_vtfi_liftGated = $null
    $script:_vtfi_malObs = $null; $script:_vtfi_goodObs = $null
    $script:_vtfi_seen = $null; $script:_vtfi_phase2 = $null; $script:_vtfi_dfMode = $null
    $script:_vtfi_pbLookup = $null
    $script:_vtfi_plat = $null
    $cutShort = [PSCustomObject]$script:_vtfi_cutShort
    $script:_vtfi_cutShort = $null; $script:_vtfi_cutShortEx = $null

    return [PSCustomObject]@{
        SchemaVersion  = 2
        ManifestPath   = $manifestPath
        FlatIndexPath  = $outFile
        Entries        = $flatOut.get_Count()
        Dimensions     = $indicesMeta.Count
        UniqueCount    = $uniqueCount
        RareCount      = $rareCount
        AltAEnabled       = [bool]$EnableAltAPrior
        AltAPBLookupLoaded = $altAPBLoaded
        AltAPBEntries      = $altAPBEntries
        AltAPriorKappa  = if ($altAPBLoaded) { $PBPriorKappa } else { $null }
        AltAUniqueCount = if ($altAPBLoaded) { $altAUniqueCount } else { $null }
        AltARareCount   = if ($altAPBLoaded) { $altARareCount   } else { $null }
        FilesScanned   = $totalProcessed
        ReportsCutShort = $cutShort
        Mtotal         = $Mtotal
        Gtotal         = $Gtotal
        MtotalBehaviour = $MtotalBeh
        GtotalBehaviour = $GtotalBeh
        EffectSizeWeighting = [bool]$script:_vtfi_effectSize
        DegenerateCorpus    = [bool]$degenerate
        BuildSeconds   = [Math]::Round($elapsed.TotalSeconds)
        BlockingZeroDims = $blockingZero
    }
}

# ---------------------------------------------------------------------------
# Invoke-ProcessBaselineScrub
#
# One-shot retroactive cleanup for a process-baseline.json that was built
# BEFORE the sandbox-artifact scrub landed. Reads the JSON, filters the
# D-list of every process entry through the same regex that Build-VTFidelityIndex
# now applies at build time, then writes the file back in-place. Runs in
# seconds vs. a ~10-minute full rebuild.
#
# Use this when:
#   - You upgraded elasticPotato\agentic\ElasticAlertAgent.psm1 but do NOT want
#     to re-run Build-VTFidelityIndex right now, AND
#   - You want stale baseline D-lists cleaned up so downstream masquerade checks
#     see a scrubbed picture instead of relying on the runtime defense-in-depth
#     filter alone.
#
# The regex is duplicated from Build-VTFidelityIndex's $script:_vtfi_sandboxArtifactRx
# so this helper is self-contained. If you change one, change both (see the
# "MUST be mirrored" contract on the builder regex).
# ---------------------------------------------------------------------------
function Invoke-ProcessBaselineScrub {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Error "process-baseline.json not found at: $Path"
        return
    }
    $rx = [regex]::new(
        '^%[a-z]+%|^c:\\users\\(user|admin|administrator|analyst|sandbox|malware)\\|^c:\\users\\[^\\]+\\desktop($|\\)|^c:\\users\\[^\\]+\\appdata\\local\\temp($|\\)',
        ([System.Text.RegularExpressions.RegexOptions]::Compiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    )
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $obj = $raw | ConvertFrom-Json
    $totalDropped = 0
    $procsTouched = 0
    $out = [ordered]@{}
    foreach ($prop in $obj.PSObject.Properties) {
        $entry = $prop.Value
        $before = @($entry.D)
        $after = @($before | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and -not $rx.IsMatch(([string]$_).ToLower()) })
        $dropped = $before.Count - $after.Count
        if ($dropped -gt 0) {
            $totalDropped += $dropped
            $procsTouched++
        }
        $out[$prop.Name] = [PSCustomObject]@{
            G = $entry.G
            M = $entry.M
            S = @($entry.S)
            D = $after
        }
    }
    ([PSCustomObject]$out) | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $Path -Encoding UTF8
    Write-Host "[Scrub] Rewrote $Path : dropped $totalDropped sandbox-artifact paths across $procsTouched process entries" -ForegroundColor Green
}
