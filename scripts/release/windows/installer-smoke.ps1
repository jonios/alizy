# Installer smoke test on a Windows CI runner (Administrator): a silent
# install starts the service; an upgrade over it keeps the kill switch
# blocking; a silent uninstall removes the service and every filter.
param([Parameter(Mandatory = $true)][string]$Installer)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'smoke-common.ps1')
$dir = Join-Path $env:ProgramFiles 'Alizy'

function Install { Start-Process -FilePath $Installer -ArgumentList '/S' -Wait }

try {
    Install
    Wait-AlizydRunning
    if (-not (Test-Path (Join-Path $dir 'wireguard.dll'))) { throw 'wireguard.dll not installed' }
    if (-not (Test-Path (Join-Path $dir 'openssh\ssh.exe'))) { throw 'bundled OpenSSH not installed' }
    if (-not (Test-Online)) { throw 'runner offline after install' }
    Enable-KillSwitch
    if (Test-Online) { throw 'kill switch on but outbound TCP still works' }

    Install # upgrade over the running install
    if (Test-Online) { throw 'the upgrade dropped the kill switch' }
    Wait-AlizydRunning
    if (Test-Online) { throw 'the upgraded service does not block' }
    Write-Host 'upgrade keeps the kill switch: ok'
} finally {
    $u = Join-Path $dir 'uninstall.exe'
    if (Test-Path $u) { Start-Process -FilePath $u -ArgumentList '/S', "_?=$dir" -Wait }
}
if (Get-Service alizyd -ErrorAction SilentlyContinue) { throw 'uninstall left the service behind' }
if (-not (Test-Online)) { throw 'uninstall did not restore connectivity' }
Write-Host 'uninstall removes service and filters: ok'
