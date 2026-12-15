param(
    [string]$PluginDirectory = (Join-Path $env:USERPROFILE '.gemini\config\plugins\gmail'),
    [string]$AppDataDirectory = (Join-Path $env:USERPROFILE '.gemini\antigravity')
)
$ErrorActionPreference = 'Stop'
# Prepare the official tool before the restricted agent process needs it.
# Never change certificate trust, plugin authentication or permission policies.
$manifest = Get-Content -LiteralPath (Join-Path $PluginDirectory 'binaries.json') -Raw | ConvertFrom-Json
$architecture = 'windows_amd64'
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') {
    $architecture = 'windows_arm64'
}
$binary = $manifest.binaries.gmail.$architecture
if (-not $binary -or $binary.sha256 -notmatch '^[a-f0-9]{64}$') { throw 'Invalid official Gmail binary manifest.' }
if ($binary.url -notmatch '^https://storage\.googleapis\.com/antigravity-public/plugin/cli/([0-9]+)/windows_(x86_64|arm64)/gmail$') {
    throw 'Unexpected Gmail download origin or path.'
}
$version = $Matches[1]
$binDirectory = Join-Path $AppDataDirectory 'plugin_data\gmail\bin'
New-Item -ItemType Directory -Path $binDirectory -Force | Out-Null
$target = Join-Path $binDirectory "gmail-$version.exe"
if ((Test-Path -LiteralPath $target) -and (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant() -eq $binary.sha256) {
    Write-Output "Verified official Gmail tool already present: $version"
    exit 0
}
$temporary = Join-Path $binDirectory ('.gmail-verified-' + [guid]::NewGuid().ToString('N') + '.tmp')
try {
    & curl.exe --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 20 --max-time 180 $binary.url --output $temporary
    if ($LASTEXITCODE -ne 0) { throw "Verified Gmail download failed (curl $LASTEXITCODE)." }
    if ((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash.ToLowerInvariant() -ne $binary.sha256) {
        throw 'Gmail binary checksum did not match the installed official plugin manifest.'
    }
    Move-Item -LiteralPath $temporary -Destination $target -Force
    Write-Output "Prepared official Gmail tool $version; SHA256 verified. Authentication and TLS settings unchanged."
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
}
