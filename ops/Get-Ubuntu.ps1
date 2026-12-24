# Run from DEV with PowerShell 7. Downloads an ISO only. Never writes to USB.
$ErrorActionPreference = 'Stop'
$profileData = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../config/ubuntu-iso.json') -Raw | ConvertFrom-Json
$base = 'https://releases.ubuntu.com/24.04/'
$name = $profileData.iso
if ($name -ne 'ubuntu-24.04.4-live-server-amd64.iso') { throw 'Unexpected ISO name' }
$path = Join-Path $HOME "Downloads/$name"
$expected = $profileData.sha256
if (-not (Test-Path -LiteralPath $path)) {
    $temp = "$path.$([guid]::NewGuid()).partial"
    curl.exe --fail --location --proto '=https' --proto-redir '=https' --retry 2 --output $temp "$base$name"
    if ($LASTEXITCODE -ne 0) { throw "Download failed. Partial file may remain at $temp" }
    if ((Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash -ne $expected) { throw "Checksum mismatch. Do not use $temp" }
    [IO.File]::Move($temp,$path)
}
if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected) { throw "Checksum mismatch. Do not use $path" }
Write-Host "SHA256 PASS  $path"
