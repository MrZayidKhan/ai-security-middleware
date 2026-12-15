$ErrorActionPreference = 'Stop'
$productRoot = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'PromptSecurityMiddleware'))
$install = Join-Path $productRoot 'ProtectedSend'
if ($PSScriptRoot -ne $install -or
    (Get-Content -LiteralPath (Join-Path $install '.protectedsend-install') -Raw).Trim() -ne 'Prompt Security Middleware - Protected Send v1') {
    throw 'This uninstaller must run from the installed Protected Send folder.'
}
if (Get-Process ProtectedSend,security-dashboard -ErrorAction SilentlyContinue) {
    throw 'Exit Protected Send from its tray menu and close Security Dashboard before uninstalling.'
}
if ((Get-Item -LiteralPath $productRoot).Attributes -band [IO.FileAttributes]::ReparsePoint -or
    @(Get-ChildItem -LiteralPath $productRoot -Force -Recurse -Attributes ReparsePoint).Count) {
    throw 'Uninstall stopped because the product folder contains a filesystem link.'
}
if ((Read-Host 'Remove Protected Send, its settings, and its security database? Type YES') -cne 'YES') { exit 0 }
& (Join-Path $install 'runtime\python.exe') -I -m security_middleware.gmail_hooks --remove --policy (Join-Path $productRoot 'gmail-policy.json')
if ($LASTEXITCODE -ne 0) { throw 'Could not unregister the Gmail hook.' }
Set-Location -LiteralPath $env:LOCALAPPDATA
Remove-Item -LiteralPath $productRoot -Force -Recurse
$menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'Prompt Security Middleware'
foreach ($file in @((Join-Path $menu 'Protected Send.lnk'), (Join-Path $menu 'Security Dashboard.lnk'),
                    (Join-Path $menu 'Uninstall Protected Send.cmd'),
                    (Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Protected Send.lnk'))) {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
}
if ((Test-Path -LiteralPath $menu) -and -not (Get-ChildItem -LiteralPath $menu -Force)) {
    Remove-Item -LiteralPath $menu
}
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PromptSecurityProtectedSend'
if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey }
Write-Host 'Protected Send and its local audit data were removed. Restart Antigravity.'
