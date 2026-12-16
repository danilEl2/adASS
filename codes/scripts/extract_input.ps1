# Запуск: из корня проекта или из codes/scripts
#   .\codes\scripts\extract_input.ps1
#   .\codes\scripts\extract_input.ps1 --only Predlagaemaya_struktura_VKR.docx
$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $ProjectRoot
python (Join-Path $PSScriptRoot "extract_input.py") @args
