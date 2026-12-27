# SPDX-License-Identifier: GPL-3.0-or-later
# Registers the synthetic acceptance host of ADR-0023 for the current user, pinned to one synthetic certificate
# for a few hours, under its
# own host name and data directory. -Unregister removes the registration and the campaign session; the trust
# store goes too and host.log, the sanitized evidence, stays. Test tooling, not an installer.
param(
    [string]$Certificate,
    [ValidateRange(1, 24)][int]$Hours = 8,
    [switch]$Unregister
)
$ErrorActionPreference = 'Stop'

$name = 'org.signport.syntheticacceptance'
$directory = Join-Path $env:LOCALAPPDATA 'SignPort-SyntheticAcceptance'
$manifest = Join-Path $directory "$name.json"
$keys = foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') { "HKCU:\Software\$vendor\NativeMessagingHosts\$name" }
foreach ($key in $keys) {
    if ((Test-Path -Path $key) -and (Get-Item -Path $key).GetValue('') -ne $manifest) {
        throw "$key points at another manifest; it is left untouched."
    }
}

if ($Unregister) {
    foreach ($key in $keys) { if (Test-Path -Path $key) { Remove-Item -Path $key } }
    foreach ($file in 'host.json', 'session.json', 'trust.json', 'trust.anchor', "$name.json") {
        $path = Join-Path $directory $file
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    Write-Output "Removed the registration of $name. host.log stays in the data directory."
    return
}

# The host compares with lowercase digits; -match and -eq here would accept either.
$Certificate = "$Certificate".ToLowerInvariant()
if ($Certificate -notmatch '^[0-9a-f]{64}$') { throw '-Certificate takes the 64 hex digits (SHA-256) of the synthetic certificate.' }
# The host refuses it again at every use; checked here so that a wrong choice fails at once.
$pinned = Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
    $hash = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($hash.ComputeHash($_.RawData) | ForEach-Object { $_.ToString('x2') }) -eq $Certificate } finally { $hash.Dispose() }
}
if (-not $pinned) { throw 'That certificate is not in the current user store.' }
foreach ($named in $pinned.Subject, $pinned.Issuer) {
    if ($named -notmatch '(^|, )OU=SIGNPORT-SYNTHETIC(,|$)') { throw 'Only a certificate with OU=SIGNPORT-SYNTHETIC in subject and issuer is accepted.' }
}
# The published executable: only that one looks for the runtime in the project and nowhere else.
$exe = Join-Path $PSScriptRoot 'bin\Release\campaign\SignPort.AcceptanceHost.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw 'Publish the host first: dotnet publish tests/SignPort.AcceptanceHost -c Release --no-restore' }
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\.dotnet\host\fxr'))) { throw 'The project runtime apps\desktop\.dotnet is missing.' }
$id = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\dev\extension-id.txt') -Raw).Trim()
if ($id -notmatch '^[a-p]{32}$') { throw 'dev\extension-id.txt does not hold an extension id' }

New-Item -ItemType Directory -Force -Path $directory | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
$write = { param($path, $value) [System.IO.File]::WriteAllText($path, ($value | ConvertTo-Json -Compress), $utf8) }
& $write (Join-Path $directory 'host.json') ([ordered]@{ development = $true; allowedExtensionIds = @($id) })
$expires = (Get-Date).ToUniversalTime().AddHours($Hours).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture)
& $write (Join-Path $directory 'session.json') ([ordered]@{ certificateSha256 = $Certificate; expiresAt = $expires })
& $write $manifest ([ordered]@{
        name            = $name
        description     = 'SignPort synthetic acceptance host (test only)'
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
    Write-Output 'No trusted installation is stored (-Unregister removes it). Run "SignPort.AcceptanceHost.exe trust add ..." again before signing.'
}
