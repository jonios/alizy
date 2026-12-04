# Helpers shared by the Windows smoke tests (dot-source this file).

function Invoke-Alizyd($obj) {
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

function Test-Online {
    $c = New-Object System.Net.Sockets.TcpClient
    try { return $c.ConnectAsync('1.1.1.1', 443).Wait(3000) } catch { return $false } finally { $c.Dispose() }
}

function Wait-AlizydRunning {
    for ($i = 0; $i -lt 60; $i++) {
        $s = Get-Service alizyd -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') { Start-Sleep 1; return }
        Start-Sleep -Milliseconds 500
    }
    throw 'service did not reach Running'
}

function Enable-KillSwitch {
    $policy = (Invoke-Alizyd @{ id = 2; cmd = 'get_policy' }).data
    $policy.kill_switch = $true
    $policy.allow_lan = $false
    Invoke-Alizyd @{ id = 3; cmd = 'set_policy'; policy = $policy } | Out-Null
    Start-Sleep 2
}
