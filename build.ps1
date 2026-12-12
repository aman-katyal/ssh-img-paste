$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $scriptDir
try {
    $running = Get-Process -Name 'SshImgPaste' -ErrorAction SilentlyContinue
    if ($running) {
        $running | Stop-Process -Force
        Start-Sleep -Milliseconds 300
    }

    cargo build --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release failed with exit code $LASTEXITCODE"
    }

    $builtExe = Join-Path $scriptDir 'target\release\ssh-img-paste.exe'
    $outExe = Join-Path $scriptDir 'SshImgPaste.exe'
    Copy-Item -Path $builtExe -Destination $outExe -Force

    Write-Host "Built $outExe"
} finally {
    Pop-Location
}
