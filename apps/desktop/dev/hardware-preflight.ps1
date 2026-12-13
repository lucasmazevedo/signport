# SPDX-License-Identifier: GPL-3.0-or-later
# Plan P2 D7: what this machine offers for the hardware campaign. Read-only. It opens no private key and
# prints no certificate name, identifier, user name or path under the profile. Windows PowerShell 5.1.
param([string]$Issuer)
$ErrorActionPreference = 'Stop'
$desktop = Split-Path -Parent $PSScriptRoot

function Report($item, $value) { Write-Output ('{0,-28} {1}' -f $item, $value) }
function Probe($item, [scriptblock]$read) {
    try { Report $item (& $read) } catch { Report $item ("unavailable ({0})" -f $_.Exception.GetType().Name) }
}

Probe 'Windows' {
    $os = Get-CimInstance Win32_OperatingSystem
    '{0}; version {1}; build {2}' -f $os.Caption, $os.Version, $os.BuildNumber
}
Probe 'OS architecture' { (Get-CimInstance Win32_OperatingSystem).OSArchitecture }
Probe 'Process architecture' { $env:PROCESSOR_ARCHITECTURE }
Probe 'Interactive session' { [Environment]::UserInteractive }
Probe 'Elevated (should be False)' {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

$dotnet = Join-Path $desktop '.dotnet\dotnet.exe'
Probe '.NET SDK (project)' {
    if (-not (Test-Path -LiteralPath $dotnet)) { 'missing: run tools/ci/install-dotnet.sh apps/desktop/.dotnet' }
    else { (& $dotnet --list-sdks | ForEach-Object { $_.Split(' ')[0] }) -join ', ' }
}
Probe '.NET runtimes (project)' {
    (& $dotnet --list-runtimes | Where-Object { $_ -match '^Microsoft\.(NETCore|WindowsDesktop)\.App ' } |
            ForEach-Object { ($_ -split ' ')[0, 1] -join ' ' }) -join '; '
}

foreach ($browser in @(@('Chrome', 'chrome.exe'), @('Edge', 'msedge.exe'))) {
    Probe $browser[0] {
        $keys = 'HKCU:', 'HKLM:' | ForEach-Object { "$_\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($browser[1])" }
        $key = $keys | Where-Object { Test-Path -Path $_ } | Select-Object -First 1
        if (-not $key) { 'not installed' } else { (Get-Item -LiteralPath (Get-Item -Path $key).GetValue('')).VersionInfo.ProductVersion }
    }
}

# Counts and public key types only. HasPrivateKey is store metadata: it opens no key.
Probe 'CurrentUser\My with key' {
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    $store.Open('ReadOnly,OpenExistingOnly')
    try {
        $keyed = @($store.Certificates | Where-Object { $_.HasPrivateKey })
        $rsa = @($keyed | Where-Object { $_.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1' -and $_.PublicKey.Key.KeySize -ge 2048 })
        $now = Get-Date
        $valid = @($rsa | Where-Object { $_.NotBefore -le $now -and $_.NotAfter -ge $now })
        '{0} certificates; {1} RSA 2048+; {2} of those within validity' -f $keyed.Count, $rsa.Count, $valid.Count
    }
    finally { $store.Close() }
}

foreach ($tool in 'git', 'bash', 'openssl', 'certutil', 'wsl') {
    Probe $tool { if (Get-Command $tool -ErrorAction SilentlyContinue) { 'found' } else { 'not on PATH' } }
}

if ($Issuer) {
    # Platform TLS validation, as the host does it; no certificate override.
    Probe 'HTTPS to the issuer' {
        [Net.ServicePointManager]::CheckCertificateRevocationList = $true
        $answer = Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -MaximumRedirection 0 -Uri "$($Issuer.TrimEnd('/'))/api/v1/instance"
        "status $($answer.StatusCode)"
    }
}
else { Report 'HTTPS to the issuer' 'not checked (pass -Issuer https://localhost:8443)' }
