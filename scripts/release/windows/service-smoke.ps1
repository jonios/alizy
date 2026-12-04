# Privileged smoke test of the real alizyd.exe service on a Windows CI runner
# (Administrator). Installs the service, turns the kill switch on through the
# pipe, checks that it blocks, survives a killed service and is removed by
# --remove-firewall, then uninstalls. Never run this on a machine you use.
param([Parameter(Mandatory = $true)][string]$Exe)
$ErrorActionPreference = 'Stop'

function Call($obj) {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'alizyd', [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(5000)
    $w = New-Object System.IO.StreamWriter($pipe)
    $r = New-Object System.IO.StreamReader($pipe)
    $w.AutoFlush = $true
    $w.WriteLine(($obj | ConvertTo-Json -Compress -Depth 20))
    $line = $r.ReadLine()
    $pipe.Dispose()
    $resp = $line | ConvertFrom-Json
    if ($resp.result.PSObject.Properties.Name -contains 'Err') { throw "daemon error: $($resp.result.Err.message)" }
    return $resp.result.Ok
}

function Online {
    $c = New-Object System.Net.Sockets.TcpClient
    try { return $c.ConnectAsync('1.1.1.1', 443).Wait(3000) } catch { return $false } finally { $c.Dispose() }
}

function WaitRunning {
    for ($i = 0; $i -lt 60; $i++) {
        if ((Get-Service alizyd).Status -eq 'Running') { Start-Sleep 1; return }
        Start-Sleep -Milliseconds 500
    }
    throw 'service did not reach Running'
}

try {
    & $Exe --install-service; if ($LASTEXITCODE) { throw 'install failed' }
    Start-Service alizyd; WaitRunning
    $hello = Call @{ id = 1; cmd = 'hello'; protocol = 1 }
    Write-Host "hello: $($hello.data.version)"
    if (-not (Online)) { throw 'runner offline before the kill switch' }

    $policy = (Call @{ id = 2; cmd = 'get_policy' }).data
    $policy.kill_switch = $true
    $policy.allow_lan = $false
    Call @{ id = 3; cmd = 'set_policy'; policy = $policy } | Out-Null
    Start-Sleep 2
    if (Online) { throw 'kill switch on but outbound TCP still works' }
    Write-Host 'kill switch blocks: ok'

    Stop-Process -Name alizyd -Force
    Start-Sleep 1
    if (Online) { throw 'kill switch lost when the service was killed' }
    Write-Host 'kill switch survives a killed service: ok'
    WaitRunning
    $status = (Call @{ id = 4; cmd = 'get_status' }).data
    Write-Host "state after restart: $($status.state)"
    if (Online) { throw 'restarted service did not keep blocking' }
    Write-Host 'restarted service keeps blocking: ok'
} finally {
    Stop-Service alizyd -ErrorAction SilentlyContinue
    & $Exe --remove-firewall
    & $Exe --uninstall-service
}
if (-not (Online)) { throw '--remove-firewall did not restore connectivity' }
Write-Host 'remove-firewall restores connectivity: ok'
