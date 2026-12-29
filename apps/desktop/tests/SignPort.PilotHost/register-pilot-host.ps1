# SPDX-License-Identifier: GPL-3.0-or-later
# Registers the pilot host of ADR-0025 for the current user: one certificate, one test document and one installation,
# on this machine, for two hours by default and never more than four. -Unregister removes the registration, the
# session, the trust store and the binding evidence; host.log, the sanitized record, stays. Not an installer.
param(
    [string]$Certificate,
    [string]$Document,
    [string]$Increment,
    [string]$Attributes,
    [string]$InstanceId,
    [string]$Issuer,
    [ValidateRange(1, 4)][int]$Hours = 2,
    [switch]$Unregister
)
$ErrorActionPreference = 'Stop'

$name = 'org.signport.pilot'
$directory = Join-Path $env:LOCALAPPDATA 'SignPort-Pilot'
$manifest = Join-Path $directory "$name.json"
$keys = foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') { "HKCU:\Software\$vendor\NativeMessagingHosts\$name" }
$foreign = @($keys | Where-Object { (Test-Path -Path $_) -and (Get-Item -Path $_).GetValue('') -ne $manifest })

if ($Unregister) {
    foreach ($key in $keys) { if ((Test-Path -Path $key) -and $foreign -notcontains $key) { Remove-Item -Path $key } }
    foreach ($file in 'host.json', 'session.json', 'trust.json', 'trust.anchor', "$name.json") {
        $path = Join-Path $directory $file
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    $binding = Join-Path $directory 'binding'
    if (Test-Path -LiteralPath $binding) { Remove-Item -LiteralPath $binding -Recurse }
    if ($foreign) { throw "$($foreign -join ', ') points at another manifest; it is left untouched." }
    Write-Output "Removed the registration of $name. host.log stays in the data directory."
    return
}
if ($foreign) { throw "$($foreign -join ', ') points at another manifest; it is left untouched." }

# The host compares with lowercase digits; -match and -eq here would accept either.
$Certificate = "$Certificate".ToLowerInvariant()
$Document = "$Document".ToLowerInvariant()
if ($Certificate -notmatch '^[0-9a-f]{64}$') { throw '-Certificate takes the 64 hex digits (SHA-256) of the authorized certificate.' }
if ($Document -notmatch '^[0-9a-f]{64}$') { throw '-Document takes the 64 hex digits (SHA-256) of the authorized test PDF.' }
$Increment = "$Increment".ToLowerInvariant()
if ($Increment -notmatch '^[0-9a-f]{64}$') { throw '-Increment takes the incrementSha256 you reviewed (SignPort.PilotHost.exe increment).' }
$Attributes = "$Attributes".ToLowerInvariant()
if ($Attributes -notmatch '^[0-9a-f]{64}$') { throw '-Attributes takes the attributesSha256 you reviewed.' }
if (-not $InstanceId) { throw '-InstanceId takes the instance id the pilot Hub shows.' }
$uri = $null
if (-not [Uri]::TryCreate($Issuer, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host -ne 'localhost') {
    throw '-Issuer takes a https://localhost address.'
}
# Store metadata only: no private key is opened here.
$pinned = Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
    $hash = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($hash.ComputeHash($_.RawData) | ForEach-Object { $_.ToString('x2') }) -eq $Certificate } finally { $hash.Dispose() }
}
if (-not $pinned) { throw 'That certificate is not in the current user store.' }
# The published executable: only that one looks for the runtime in the project and nowhere else.
$exe = Join-Path $PSScriptRoot 'bin\Release\campaign\SignPort.PilotHost.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw 'Publish the host first: dotnet publish tests/SignPort.PilotHost -c Release --no-restore' }
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\.dotnet\host\fxr'))) { throw 'The project runtime apps\desktop\.dotnet is missing.' }
$id = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\dev\extension-id.txt') -Raw).Trim()
if ($id -notmatch '^[a-p]{32}$') { throw 'dev\extension-id.txt does not hold an extension id' }

New-Item -ItemType Directory -Force -Path $directory | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
$write = { param($path, $value) [System.IO.File]::WriteAllText($path, ($value | ConvertTo-Json -Compress), $utf8) }
& $write (Join-Path $directory 'host.json') ([ordered]@{ development = $true; allowedExtensionIds = @($id) })
$guid = [string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $machine = -join ($sha.ComputeHash($utf8.GetBytes($guid)) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
$now = (Get-Date).ToUniversalTime()
$format = "yyyy-MM-dd'T'HH:mm:ss'Z'"
$expires = $now.AddHours($Hours).ToString($format, [cultureinfo]::InvariantCulture)
& $write (Join-Path $directory 'session.json') ([ordered]@{
        certificateSha256 = $Certificate
        documentSha256    = $Document
        incrementSha256   = $Increment
        attributesSha256  = $Attributes
        instanceId        = $InstanceId
        issuer            = $Issuer
        machine           = $machine
        createdAt         = $now.ToString($format, [cultureinfo]::InvariantCulture)
        expiresAt         = $expires
    })
New-Item -ItemType Directory -Force -Path (Join-Path $directory 'binding') | Out-Null
& $write $manifest ([ordered]@{
        name            = $name
        description     = 'SignPort pilot host (homologation only)'
        path            = (Resolve-Path -LiteralPath $exe).Path
        type            = 'stdio'
        allowed_origins = @("chrome-extension://$id/")
    })
foreach ($key in $keys) {
    New-Item -Path $key -Force | Out-Null
    Set-Item -Path $key -Value $manifest
}
Write-Output "Registered $name until $expires."
if (-not (Test-Path -LiteralPath (Join-Path $directory 'trust.json'))) {
    Write-Output 'No trusted installation is stored (-Unregister removes it). Run "SignPort.PilotHost.exe trust add ..." again before signing.'
}
