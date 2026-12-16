param([int]$OwnerProcess)
$ErrorActionPreference = 'Stop'
$productRoot = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'PromptSecurityMiddleware'))
$install = Join-Path $productRoot 'ProtectedSend'
if ($PSScriptRoot -ne $install -or
    (Get-Content -LiteralPath (Join-Path $install '.protectedsend-install') -Raw).Trim() -ne 'Prompt Security Middleware - Protected Send v1') {
    throw 'This uninstaller must run from the installed Protected Send folder.'
}
if ($OwnerProcess) {
    $owner = Get-Process -Id $OwnerProcess -ErrorAction SilentlyContinue
    if ($owner -and $owner.Path -ne (Join-Path $install 'ProtectedSend.exe')) { throw 'Invalid uninstall owner.' }
    if ($owner -and -not $owner.WaitForExit(15000)) { throw 'Protected Send did not close.' }
}
if (Get-Process ProtectedSend,security-dashboard -ErrorAction SilentlyContinue) {
    throw 'Exit Protected Send from its tray menu and close Security Dashboard before uninstalling.'
}
if ((Get-Item -LiteralPath $productRoot).Attributes -band [IO.FileAttributes]::ReparsePoint -or
    @(Get-ChildItem -LiteralPath $productRoot -Force -Recurse -Attributes ReparsePoint).Count) {
    throw 'Uninstall stopped because the product folder contains a filesystem link.'
}
if (-not $OwnerProcess -and (Read-Host 'Remove Protected Send, its settings, and its security database? Type YES') -cne 'YES') { exit 0 }
& (Join-Path $install 'runtime\python.exe') -I -m security_middleware.gmail_hooks --remove --policy (Join-Path $productRoot 'gmail-policy.json')
if ($LASTEXITCODE -ne 0) { throw 'Could not unregister the Gmail hook.' }
Set-Location -LiteralPath $env:LOCALAPPDATA
Remove-Item -LiteralPath $productRoot -Force -Recurse
$programs = [Environment]::GetFolderPath('Programs')
if ($programs) {
    $menu = Join-Path $programs 'Prompt Security Middleware'
    foreach ($name in @('Protected Send.lnk', 'Security Dashboard.lnk', 'Uninstall Protected Send.cmd')) {
        $file = Join-Path $menu $name
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
    if ((Test-Path -LiteralPath $menu) -and -not (Get-ChildItem -LiteralPath $menu -Force)) {
        Remove-Item -LiteralPath $menu
    }
}
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
if ($desktop) {
    $shortcut = Join-Path $desktop 'Protected Send.lnk'
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut -Force }
}
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PromptSecurityProtectedSend'
if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey }
Write-Host 'Protected Send and its local audit data were removed. Restart Antigravity.'
