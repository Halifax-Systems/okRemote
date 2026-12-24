# Needs Visual Studio 2022 build tools (C++ workload) and WebView2. Produces MSI, NSIS setup and a portable zip.
$ErrorActionPreference = 'Stop'
Set-Location "$PSScriptRoot\..\app"
npm ci
if ($LASTEXITCODE) { throw "npm ci failed ($LASTEXITCODE)" }
npx tauri build
if ($LASTEXITCODE) { throw "tauri build failed ($LASTEXITCODE)" }
$version = (Get-Content src-tauri\tauri.conf.json -Raw | ConvertFrom-Json).version
$out = "..\dist\$version\windows"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item "..\target\release\bundle\msi\okRemote_${version}_*.msi" $out
Copy-Item "..\target\release\bundle\nsis\okRemote_${version}_*.exe" $out
$tmp = Join-Path $env:TEMP 'okremote-portable'
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null
Copy-Item ..\target\release\okremote.exe "$tmp\okRemote.exe"
New-Item -ItemType File "$tmp\portable" | Out-Null
Compress-Archive -Path "$tmp\*" -DestinationPath "$out\okRemote-portable.zip"
