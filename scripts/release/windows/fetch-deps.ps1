# Download the third-party files the Windows installer bundles, verify each
# against the SHA-256 pinned in deps.json, and lay them out in
# src-tauri/windows/deps/ (wireguard.dll, wintun.dll, tun2socks.exe,
# openssh\, licenses\). A hash mismatch aborts: nothing unverified is used.
param([string]$Out = (Join-Path $PSScriptRoot '..\..\..\src-tauri\windows\deps'))
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$lock = Get-Content (Join-Path $PSScriptRoot 'deps.json') -Raw | ConvertFrom-Json
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("alizy-deps-" + [guid]::NewGuid())
New-Item -ItemType Directory -Force -Path $work, $Out | Out-Null
try {
    foreach ($d in $lock.deps) {
        $file = Join-Path $work ($d.name + [System.IO.Path]::GetExtension(([uri]$d.url).AbsolutePath))
        Write-Host "fetch $($d.name) $($d.version)"
        Invoke-WebRequest -Uri $d.url -OutFile $file -UseBasicParsing
        $hash = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant()
        if ($hash -ne $d.sha256) { throw "$($d.name): SHA-256 $hash does not match the pinned $($d.sha256)" }
        if ($d.raw) {
            $dest = Join-Path $Out $d.raw
            New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
            Copy-Item $file $dest -Force
            continue
        }
        $x = Join-Path $work ($d.name + '-x')
        Expand-Archive -Path $file -DestinationPath $x -Force
        foreach ($p in $d.files.PSObject.Properties) {
            $src = Join-Path $x $p.Name
            if (-not (Test-Path $src -PathType Leaf)) { throw "$($d.name): $($p.Name) missing from the archive" }
            $dest = Join-Path $Out $p.Value
            New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
            Copy-Item $src $dest -Force
        }
    }
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
Write-Host "dependencies ready in $Out"
