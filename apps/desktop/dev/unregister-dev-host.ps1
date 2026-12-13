# SPDX-License-Identifier: GPL-3.0-or-later
# Removes what register-dev-host.ps1 wrote. A configuration not marked "development" is left untouched.
$ErrorActionPreference = 'Stop'

$name = 'org.signport.nativehost'
$directory = Join-Path $env:LOCALAPPDATA 'SignPort'
$config = Join-Path $directory 'host.json'
if ((Test-Path -LiteralPath $config) -and -not (Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).development) {
    throw "$config is not a development configuration; nothing was removed."
}

foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') {
    $key = "HKCU:\Software\$vendor\NativeMessagingHosts\$name"
    if (Test-Path -Path $key) { Remove-Item -Path $key }
}
foreach ($file in $config, (Join-Path $directory "$name.json")) {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
}
Write-Output "Removed the development registration of $name"
