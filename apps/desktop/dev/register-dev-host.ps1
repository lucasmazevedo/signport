# SPDX-License-Identifier: GPL-3.0-or-later
# Developer registration of the native host for the current user (plan P2 §11.1). Not an installer.
# Writes the development extension id into a configuration marked "development" and into the host
# manifest, and registers that manifest for Chrome and Edge. unregister-dev-host.ps1 removes it all.
param(
    [Parameter(Mandatory = $true)][string]$HostPath
)
$ErrorActionPreference = 'Stop'

$name = 'org.signport.nativehost'
$exe = (Resolve-Path -LiteralPath $HostPath).Path
$id = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension-id.txt') -Raw).Trim()
if ($id -notmatch '^[a-p]{32}$') { throw 'extension-id.txt does not hold an extension id' }

$directory = Join-Path $env:LOCALAPPDATA 'SignPort'
$config = Join-Path $directory 'host.json'
$manifest = Join-Path $directory "$name.json"
if (Test-Path -LiteralPath $config) {
    $existing = (Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).development
    if (-not ($existing -is [bool] -and $existing)) {
        throw "$config exists and is not a development configuration; it is left untouched."
    }
}
$keys = foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') { "HKCU:\Software\$vendor\NativeMessagingHosts\$name" }
foreach ($key in $keys) {
    if ((Test-Path -Path $key) -and (Get-Item -Path $key).GetValue('') -ne $manifest) {
        throw "$key points at another manifest; it is left untouched."
    }
}
New-Item -ItemType Directory -Force -Path $directory | Out-Null

$utf8 = New-Object System.Text.UTF8Encoding($false)
$configJson = [ordered]@{ development = $true; allowedExtensionIds = @($id) } | ConvertTo-Json -Compress
[System.IO.File]::WriteAllText($config, $configJson, $utf8)
$manifestJson = [ordered]@{
    name            = $name
    description     = 'SignPort native host (development registration)'
    path            = $exe
    type            = 'stdio'
    allowed_origins = @("chrome-extension://$id/")
} | ConvertTo-Json
[System.IO.File]::WriteAllText($manifest, $manifestJson, $utf8)

foreach ($key in $keys) {
    New-Item -Path $key -Force | Out-Null
    Set-Item -Path $key -Value $manifest
}
Write-Output "Registered $name for extension $id -> $exe"
