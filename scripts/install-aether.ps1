$ErrorActionPreference = "Stop"

$release = "https://github.com/CluvexStudio/Aether/releases/latest/download/aether-windows-x86_64.zip"
$root = Join-Path $env:LOCALAPPDATA "Programs\WARP-Tunnel"
$engine = Join-Path $root "engine"
$archive = Join-Path $env:TEMP "aether-windows-x86_64.zip"

New-Item -ItemType Directory -Force -Path $engine | Out-Null
Write-Host "Downloading the official Aether Windows x86_64 release..."
Invoke-WebRequest -Uri $release -OutFile $archive
Expand-Archive -LiteralPath $archive -DestinationPath $engine -Force

$exe = Get-ChildItem -Path $engine -Filter "aether.exe" -Recurse | Select-Object -First 1
if (-not $exe) { throw "aether.exe was not found in the downloaded archive." }

Write-Host ""
Write-Host "Aether installed at: $($exe.FullName)"
Write-Host "Paste this path into the Aether executable field in WARP-Tunnel."
