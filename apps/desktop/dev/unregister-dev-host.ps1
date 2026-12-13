# SPDX-License-Identifier: GPL-3.0-or-later
# Removes what register-dev-host.ps1 wrote, and the Windows Error Reporting exclusion the host adds for
# itself. A configuration not marked "development" and keys pointing elsewhere are left untouched.
$ErrorActionPreference = 'Stop'

$name = 'org.signport.nativehost'
$directory = Join-Path $env:LOCALAPPDATA 'SignPort'
$config = Join-Path $directory 'host.json'
if (Test-Path -LiteralPath $config) {
    $existing = (Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).development
    if (-not ($existing -is [bool] -and $existing)) {
        throw "$config is not a development configuration; nothing was removed."
    }
}
$manifest = Join-Path $directory "$name.json"

foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') {
    $key = "HKCU:\Software\$vendor\NativeMessagingHosts\$name"
    if ((Test-Path -Path $key) -and (Get-Item -Path $key).GetValue('') -eq $manifest) { Remove-Item -Path $key }
}
$excluded = 'HKCU:\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
if (Test-Path -Path $excluded) {
    foreach ($value in (Get-Item -Path $excluded).Property) {
        if ($value -like '*SignPort.NativeHost.exe') { Remove-ItemProperty -Path $excluded -Name $value }
    }
}
foreach ($file in $config, $manifest) {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
}
Write-Output "Removed the development registration of $name"
