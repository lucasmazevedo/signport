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

# Tools. The campaign runs its Windows side from Git Bash and its Hub and Engine in WSL2 or on another Linux host, so a bare
# "found" is not enough: System32\bash.exe is the WSL launcher, not Git Bash, and Git for Windows keeps openssl.exe in usr\bin,
# which is normally not on the PowerShell PATH (the campaign notes call it by that path). Only the kind of each tool is printed.
$gitRoots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:LOCALAPPDATA 'Programs')) |
    Where-Object { $_ } | ForEach-Object { Join-Path $_ 'Git' }
function Find-GitTool($relative) {
    foreach ($root in $gitRoots) {
        $candidate = Join-Path $root $relative
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
}
Probe 'git' { if (Get-Command git -ErrorAction SilentlyContinue) { 'found' } else { 'not on PATH' } }
Probe 'certutil' { if (Get-Command certutil -ErrorAction SilentlyContinue) { 'found' } else { 'not on PATH' } }
Probe 'bash' {
    $all = @(Get-Command bash -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
    $wsl = @($all | Where-Object { $_ -match '\\(System32|WindowsApps)\\bash\.exe$' })
    $git = Find-GitTool 'bin\bash.exe'
    $onPath = @($all | Where-Object { $wsl -notcontains $_ })
    if ($onPath.Count -gt 0) { 'found (Git or other bash on PATH)' }
    elseif ($git -and $wsl.Count -gt 0) { 'Git Bash installed but not on PATH; bash on PATH is the WSL launcher: start Git Bash itself' }
    elseif ($git) { 'Git Bash installed, not on PATH: start Git Bash itself' }
    elseif ($wsl.Count -gt 0) { 'only the WSL launcher (bash.exe): Git for Windows is missing' }
    else { 'not found' }
}
Probe 'openssl' {
    if (Get-Command openssl -ErrorAction SilentlyContinue) { 'found on PATH' }
    elseif (Find-GitTool 'usr\bin\openssl.exe') { 'found in Git for Windows usr\bin (not on the PowerShell PATH; use that path)' }
    else { 'not found' }
}
Probe 'wsl' {
    if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) { return 'not on PATH' }
    $ErrorActionPreference = 'Continue'   # native stderr lines must not become terminating errors under the script's Stop
    # wsl.exe writes UTF-16: drop the NUL bytes before counting. The distribution names are not printed.
    $listed = @(& wsl.exe -l -q 2>&1 | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ })
    $failed = $LASTEXITCODE -ne 0
    $global:LASTEXITCODE = 0   # this probe's native exit status must not become the script's
    if ($failed -or $listed.Count -eq 0) { 'wsl.exe found, no installed distribution reported' }
    else { 'found, {0} distribution(s) installed' -f $listed.Count }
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
