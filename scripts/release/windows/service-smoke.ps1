# Privileged smoke test of the real alizyd.exe service on a Windows CI runner
# (Administrator). Installs the service, turns the kill switch on through the
# pipe, checks that it blocks, survives a killed service and is removed by
# --remove-firewall, then uninstalls. Never run this on a machine you use.
param([Parameter(Mandatory = $true)][string]$Exe)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'smoke-common.ps1')

try {
    & $Exe --install-service; if ($LASTEXITCODE) { throw 'install failed' }
    Wait-AlizydRunning
    $hello = Invoke-Alizyd @{ id = 1; cmd = 'hello'; protocol = 1 }
    Write-Host "hello: $($hello.data.version)"
    if (-not (Test-Online)) { throw 'runner offline before the kill switch' }

    Enable-KillSwitch
    if (Test-Online) { throw 'kill switch on but outbound TCP still works' }
    Write-Host 'kill switch blocks: ok'

    Stop-Process -Name alizyd -Force
    Start-Sleep 1
    if (Test-Online) { throw 'kill switch lost when the service was killed' }
    Write-Host 'kill switch survives a killed service: ok'
    Wait-AlizydRunning
    if (Test-Online) { throw 'restarted service did not keep blocking' }
    Write-Host 'restarted service keeps blocking: ok'
} finally {
    & $Exe --uninstall-service
    & $Exe --remove-firewall
}
if (-not (Test-Online)) { throw '--remove-firewall did not restore connectivity' }
Write-Host 'remove-firewall restores connectivity: ok'
