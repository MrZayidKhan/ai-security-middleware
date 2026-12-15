param([switch]$Apply)
$ErrorActionPreference = 'Stop'
$workspaceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')).TrimEnd('\')
$workspacePrefix = $workspaceRoot + '\'
$results = [Collections.Generic.List[object]]::new()

function Assert-WorkspaceTarget([string]$Path) {
    $absolute = [IO.Path]::GetFullPath($Path)
    if (-not $absolute.StartsWith($workspacePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Cleanup target escapes workspace: $absolute"
    }
    $ancestor = Split-Path -Parent $absolute
    while ($ancestor) {
        if ((Get-Item -LiteralPath $ancestor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Cleanup path has a reparse-point ancestor.'
        }
        if ($ancestor -eq $workspaceRoot) { break }
        $ancestor = Split-Path -Parent $ancestor
    }
    $item = Get-Item -LiteralPath $absolute -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not cleanup targets.' }
    if ($item.PSIsContainer) {
        $links = @(Get-ChildItem -LiteralPath $absolute -Recurse -Force -Attributes ReparsePoint)
        if ($links.Count) { throw 'Cleanup target contains a reparse point.' }
        $gitMetadata = @(Get-ChildItem -LiteralPath $absolute -Recurse -Force -Filter '.git')
        if ($gitMetadata.Count) { throw 'Cleanup will not remove Git metadata or nested checkouts.' }
    }
    return $absolute
}

function Tree-Bytes([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer) { return [long]$item.Length }
    return [long](Get-ChildItem -LiteralPath $Path -Recurse -Force -File | Measure-Object Length -Sum).Sum
}

# Retain one current copy of the binaries before removing Cargo/native build caches.
$copies = @(
    @('rust-dashboard\target\x86_64-pc-windows-msvc\release\security-dashboard.exe', 'dist\dashboard\security-dashboard.exe'),
    @('dist\live-verification-launcher\ProtectedSend.exe', 'dist\native-launcher\ProtectedSend.exe'),
    @('models\pretrained\horizon-small-updated-candidate\regression_scores.json', 'data\processed\e06f9626dc214338093993e1ac7a6bc687b1a555_regression_scores.json')
)
foreach ($pair in $copies) {
    $source = Join-Path $workspaceRoot $pair[0]
    $destination = Join-Path $workspaceRoot $pair[1]
    if (Test-Path -LiteralPath $source) {
        $source = Assert-WorkspaceTarget $source
        if ($Apply) {
            $destinationParent = Split-Path -Parent $destination
            $existingParent = $destinationParent
            while (-not (Test-Path -LiteralPath $existingParent)) { $existingParent = Split-Path -Parent $existingParent }
            if ($existingParent -ne $workspaceRoot) { $null = Assert-WorkspaceTarget $existingParent }
            if (Test-Path -LiteralPath $destination) { $null = Assert-WorkspaceTarget $destination }
            New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
            Copy-Item -LiteralPath $source -Destination $destination -Force
            if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $destination).Hash) {
                throw 'Retained artifact verification failed; cleanup stopped.'
            }
        }
        $results.Add([pscustomobject]@{ Path=$pair[1]; Status=$(if ($Apply) {'retain-verified-copy'} else {'retain-copy-planned'}); Bytes=0; Detail=$pair[0] })
    }
}

$targets = @(
    'rust-dashboard\target', '.pytest_cache',
    'dist\ensemble-launcher', 'dist\ensemble-runtime', 'dist\ensemble-wheel', 'dist\live-verification-launcher',
    'models\candidates', 'models\pretrained\horizon-small-updated-candidate',
    'runtime_data\gateway-wheel-aefc1f71b51e473eb54647a2950d4371',
    'runtime_data\package-smoke-52b590f936654055980b6a279be19ed7',
    'runtime_data\standalone-smoke-0bb29a3eacf144abbd9a41830bb6cfb3',
    'runtime_data\pr-series', 'runtime_data\pytest-live-mail-final', 'runtime_data\pytest-mail-scope-live',
    'runtime_data\test-ensemble-setup-fix', 'runtime_data\test-evaluation-provenance', 'runtime_data\test-live-scopes'
)
foreach ($scope in @('security_middleware','scripts','tests','packaging','integrations')) {
    $directory = Join-Path $workspaceRoot $scope
    foreach ($cache in @(Get-ChildItem -LiteralPath $directory -Directory -Recurse -Force -Filter '__pycache__')) {
        $targets += $cache.FullName.Substring($workspacePrefix.Length)
    }
}
foreach ($relative in ($targets | Select-Object -Unique)) {
    $path = Join-Path $workspaceRoot $relative
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $before = 0
    try {
        $path = Assert-WorkspaceTarget $path
        $before = Tree-Bytes $path
        if ($Apply) { Remove-Item -LiteralPath $path -Force -Recurse }
        $results.Add([pscustomobject]@{ Path=$relative; Status=$(if ($Apply) {'removed'} else {'planned'}); Bytes=$before; Detail='' })
    } catch {
        $remaining = $before
        try { $remaining = Tree-Bytes $path } catch { }
        $results.Add([pscustomobject]@{ Path=$relative; Status='blocked-or-partial'; Bytes=[Math]::Max(0,$before-$remaining); Detail=$_.Exception.Message })
    }
}
if ($Apply) {
    $report = [pscustomobject]@{
        Applied=$true; CreatedUtc=[DateTime]::UtcNow.ToString('o')
        ReclaimedBytes=[long](($results | Where-Object Status -in @('removed','blocked-or-partial') | Measure-Object Bytes -Sum).Sum)
        Items=@($results)
    }
    $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $workspaceRoot 'docs\cleanup_report.json') -Encoding utf8
}
$results | Format-Table Path,Status,Bytes -AutoSize
