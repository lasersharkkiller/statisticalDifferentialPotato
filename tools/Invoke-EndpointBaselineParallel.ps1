<#
.SYNOPSIS
    Parallel VT pull for an endpoint gold-image catalog (Hash,FileName,OsName) into
    the known-good 'endpoints' corpus branch. Models Invoke-OtQueryParallel but takes
    a single hash-only catalog (no FullPath / staging layout) and a configurable branch.

.DESCRIPTION
    Get-VTBaseline is single-threaded; a ~94k-hash gold image is latency-bound (~700ms
    per VT round-trip) and would take ~32h serially. This shards the de-duplicated work
    list across N workers, each running Get-OtBaseline on its shard with -Branch endpoints,
    pulling main + behaviour reports to output-baseline\VirusTotal-main|behaviors\<Branch>\<Vendor>.
    Workers write 404s to per-worker MissingHashes.q<N>.csv (Export-Csv -Append is not
    safe across processes); this script merges them at the end.

    Dedup is against EVERY existing report (all branches) + MissingHashes, so hashes
    already pulled anywhere (e.g. the few resolved under NSRL) are never re-queried.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CatalogCsv,
    [string]$Branch     = 'endpoints',
    [string]$Vendor     = 'RHEL-8.10-TAK',
    [int]$Workers       = 16,
    [int]$MinDelayMs    = 12,
    [int]$Limit         = 0,
    [string]$Repo       = (Split-Path $PSScriptRoot -Parent),
    [string]$LogDir     = $(Join-Path ([System.IO.Path]::GetTempPath()) 'endpoint-baseline-parallel'),
    [switch]$WhatIfPlan
)
$ErrorActionPreference = 'Stop'
Set-Location $Repo
if (-not (Test-Path $CatalogCsv)) { Write-Error "Catalog not found: $CatalogCsv"; return }
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
Get-ChildItem (Join-Path $LogDir 'shard*.csv')  -ErrorAction SilentlyContinue | Remove-Item -Force
Get-ChildItem (Join-Path $LogDir 'worker*.log') -ErrorAction SilentlyContinue | Remove-Item -Force
Get-ChildItem (Join-Path $LogDir 'worker*.err') -ErrorAction SilentlyContinue | Remove-Item -Force

function New-HS { $h = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase); Write-Output $h -NoEnumerate }

Write-Host ""
Write-Host "=== Parallel endpoint baseline pull: $Workers workers, ${MinDelayMs}ms each -> $Branch\$Vendor ===" -ForegroundColor Cyan

# --- what has already been asked about (any branch report on disk + 404 trackers) ---
$asked = New-HS
$mainRoot = Join-Path $Repo 'output-baseline\VirusTotal-main'
if (Test-Path $mainRoot) {
    foreach ($f in [System.IO.Directory]::EnumerateFiles($mainRoot, '*.json', 'AllDirectories')) {
        [void]$asked.Add([System.IO.Path]::GetFileNameWithoutExtension($f))
    }
}
$onDisk = $asked.Count
foreach ($g in @('output\MissingHashes.csv', 'output\MissingHashes.q*.csv')) {
    foreach ($f in @(Get-ChildItem (Join-Path $Repo $g) -ErrorAction SilentlyContinue)) {
        Import-Csv $f.FullName | ForEach-Object { if ($_.Hash) { [void]$asked.Add($_.Hash) } }
    }
}
Write-Host ("  reports already on disk: {0:N0}  |  asked-about total (incl 404s): {1:N0}" -f $onDisk, $asked.Count)

# --- build de-duplicated work list from the catalog ---
$claimed = New-HS
$work = [System.Collections.Generic.List[object]]::new()
foreach ($r in Import-Csv $CatalogCsv) {
    if ($Limit -gt 0 -and $work.Count -ge $Limit) { break }
    $h = ($r.Hash).Trim()
    if (-not $h) { continue }
    if ($asked.Contains($h) -or -not $claimed.Add($h)) { continue }
    $work.Add([pscustomobject]@{ Hash = $h; FileName = $r.FileName; OsName = $r.OsName })
}
Write-Host ("  new hashes to pull: {0:N0}" -f $work.Count)
if ($work.Count -eq 0) { Write-Host "  nothing to do." -ForegroundColor Green; return }

# --- shard ---
$plan = @{}
for ($i = 1; $i -le $Workers; $i++) { $plan[$i] = [System.Collections.Generic.List[object]]::new() }
for ($j = 0; $j -lt $work.Count; $j++) { $plan[(($j % $Workers) + 1)].Add($work[$j]) }
foreach ($w in ($plan.Keys | Sort-Object)) { Write-Host ("  worker {0,2}: {1,8:N0}" -f $w, $plan[$w].Count) }
if ($WhatIfPlan) { Write-Host "  -WhatIfPlan: stopping before launch." -ForegroundColor Yellow; return }

$workerScript = Join-Path $LogDir 'endpointworker.ps1'
@'
param([string]$Repo, [string]$Shard, [string]$Vendor, [string]$Branch, [int]$MinDelayMs, [string]$Suffix)
$ErrorActionPreference = 'Continue'
Set-Location $Repo
Import-Module (Join-Path $Repo 'baseline\OtBaseline.psm1') -Force
Get-OtBaseline -CatalogCsv $Shard -Vendor $Vendor -Category 'gold-image' -Product 'gold-image' `
    -Branch $Branch -Enterprise -EnterpriseMinDelayMs $MinDelayMs -TrackerSuffix $Suffix
'@ | Set-Content -LiteralPath $workerScript -Encoding UTF8

$procs = @()
foreach ($w in ($plan.Keys | Sort-Object)) {
    if ($plan[$w].Count -eq 0) { continue }
    $shard = Join-Path $LogDir ("shard{0}.csv" -f $w)
    $plan[$w] | Export-Csv -LiteralPath $shard -NoTypeInformation
    $log = Join-Path $LogDir ("worker{0}.log" -f $w)
    $procs += Start-Process -FilePath 'pwsh' -PassThru -WindowStyle Hidden `
        -ArgumentList @('-NoProfile','-File',$workerScript,'-Repo',$Repo,'-Shard',$shard,
                        '-Vendor',$Vendor,'-Branch',$Branch,'-MinDelayMs',$MinDelayMs,'-Suffix',(".q{0}" -f $w)) `
        -RedirectStandardOutput $log -RedirectStandardError ($log -replace '\.log$','.err')
    Write-Host ("  launched worker {0} (pid {1})" -f $w, $procs[-1].Id)
}

Write-Host ""; Write-Host "  waiting for $($procs.Count) workers..." -ForegroundColor DarkCyan
$t0 = Get-Date
$procs | Wait-Process
$mins = ((Get-Date) - $t0).TotalMinutes
Write-Host ("  all workers finished in {0:N1} min" -f $mins) -ForegroundColor Green

# --- merge per-worker 404 trackers into the shared one ---
$mhMain = Join-Path $Repo 'output\MissingHashes.csv'
$qParts = @(Get-ChildItem (Join-Path $Repo 'output\MissingHashes.q*.csv') -ErrorAction SilentlyContinue)
if ($qParts.Count -gt 0) {
    $new      = @(foreach ($p in $qParts) { Import-Csv $p.FullName })
    $existing = @(if (Test-Path $mhMain) { Import-Csv $mhMain })
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $keep = @(foreach ($r in @($existing + $new)) { if ($r.Hash -and $seen.Add($r.Hash)) { $r } })
    $keep | Export-Csv -LiteralPath $mhMain -NoTypeInformation
    Write-Host ("  MissingHashes: {0:N0} + {1:N0} new -> {2:N0}" -f $existing.Count, $new.Count, $keep.Count)
    $qParts | Remove-Item -Force
}

$missed = 0; $err = 0
foreach ($l in @(Get-ChildItem (Join-Path $LogDir 'worker*.log') -ErrorAction SilentlyContinue)) {
    $t = Get-Content $l.FullName -Raw
    $missed += ([regex]::Matches($t, '\[404\] not in VT')).Count
    $err    += ([regex]::Matches($t, '\[ERROR\]')).Count
}
$found = $work.Count - $missed - $err
Write-Host ("  pulled(in VT) {0:N0}, 404 {1:N0} ({2:N1}%), errors {3:N0}  in {4:N1} min  (~{5:N0}/min)" -f `
    $found, $missed, $(if($work.Count){100.0*$missed/$work.Count}else{0}), $err, $mins, ($work.Count/[math]::Max(0.1,$mins))) -ForegroundColor Green
Write-Host "  worker logs: $LogDir" -ForegroundColor DarkCyan
