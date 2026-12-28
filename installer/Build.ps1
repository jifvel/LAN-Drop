param([string]$WixBin)
$ErrorActionPreference="Stop"
Set-Location (Split-Path $PSScriptRoot)
python -m PyInstaller --clean --noconfirm --onefile --windowed --name LAN-Drop --icon assets\land_drop.ico --version-file build_tools\version_info.txt --collect-all tkinterdnd2 --add-data "assets;assets" lan_drop.py
if($LASTEXITCODE){throw "PyInstaller failed"}
& "$WixBin\candle.exe" -nologo -arch x64 -out build\LAN.wixobj installer\LAN.wxs
if($LASTEXITCODE){throw "candle failed"}
& "$WixBin\light.exe" -nologo -ext "$WixBin\WixUIExtension.dll" -cultures:zh-cn -out dist\LAN-Drop-1.2.2-x64.msi build\LAN.wixobj
if($LASTEXITCODE){throw "light failed"}
