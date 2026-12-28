# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# The pilot of ADR-0025 on Windows 11, synthetic data only. See README.md. Nothing here uses a real certificate.
#   .\pilot.ps1 eligibility | start [-Hours 1..4] | status | collect -File PDF | stop
#   "services" and "rehearse" are the parts that also run without Windows, for CI.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('eligibility', 'start', 'status', 'collect', 'stop', 'services', 'rehearse')]
    [string]$Action,
    [string]$File,
    [ValidateRange(1, 4)][int]$Hours = 2
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\lab\lab.ps1') functions

# What differs from the laboratory: its own folder, containers, volumes, host and registration.
$lab = Join-Path $userHome 'signport-pilot'
$stateFile = Join-Path $lab 'state.json'
$env:LAB_DIR = $lab -replace '\\', '/'
$hostData = Join-Path $localData 'SignPort-Pilot'
$binding = Join-Path $hostData 'binding'
$env:PILOT_BINDING = $binding -replace '\\', '/'
$hostName = 'org.signport.pilot'
$hostExe = Join-Path $desktop 'tests\SignPort.PilotHost\bin\Release\campaign\SignPort.PilotHost.exe'
$register = Join-Path $desktop 'tests\SignPort.PilotHost\register-pilot-host.ps1'
$composeFiles = @('-p', 'signport-pilot', '-f', (Join-Path $root 'tools\lab\compose.yaml'), '-f', (Join-Path $PSScriptRoot 'compose.yaml'))
$preserved = Join-Path $userHome 'signport-pilot-preservado'

# ---- eligibility: public data and store metadata only. No private key is opened and nothing is downloaded.

function Eligibility {
    if (-not $onWindows) { throw 'eligibility is for Windows.' }
    if (-not ('SignPortPilot.KeyInfo' -as [type])) {
        Add-Type -Namespace SignPortPilot -Name KeyInfo -MemberDefinition @'
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public struct Info { public string Container; public string Provider; public uint Type; public uint Flags; public uint Count; public System.IntPtr Params; public uint KeySpec; }
[System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true)]
private static extern bool CertGetCertificateContextProperty(System.IntPtr context, uint property, System.IntPtr data, ref uint size);
// CERT_KEY_PROV_INFO_PROP_ID: what the store recorded about the key. The provider and its key are not touched.
public static string Describe(System.IntPtr context) {
    uint size = 0;
    if (!CertGetCertificateContextProperty(context, 2, System.IntPtr.Zero, ref size)) return "not recorded";
    System.IntPtr data = System.Runtime.InteropServices.Marshal.AllocHGlobal((int)size);
    try {
        if (!CertGetCertificateContextProperty(context, 2, data, ref size)) return "not recorded";
        Info info = (Info)System.Runtime.InteropServices.Marshal.PtrToStructure(data, typeof(Info));
        return (info.Type == 0 ? "CNG, " : "CAPI type " + info.Type + ", ") + info.Provider;
    } finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(data); }
}
'@
    }
    $issuers = foreach ($name in 'CA', 'Root') {
        foreach ($location in 'CurrentUser', 'LocalMachine') { Get-ChildItem "Cert:\$location\$name" }
    }
    $number = 0
    foreach ($cert in @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey })) {
        $number++
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
        $key = if ($rsa) { "RSA $($rsa.KeySize)" } else { 'not RSA' }
        # Issuers by name in the local stores: a path to look at, not a validation.
        $path = @(); $current = $cert
        while ($path.Count -lt 8 -and $current.Subject -ne $current.Issuer) {
            $current = @($issuers | Where-Object { $_.Subject -eq $current.Issuer })[0]
            if (-not $current) { break }
            $path += $current
        }
        $complete = [bool]($current -and $current.Subject -eq $current.Issuer)
        $usage = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' } | ForEach-Object { $_.KeyUsages })
        $expired = $cert.NotAfter -lt (Get-Date)
        # The holder's name, the fingerprint and the serial number are never written.
        Write-Output "certificate $number"
        Write-Output "  issuer      $($cert.GetNameInfo('SimpleName', $true))"
        Write-Output "  valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))$(if ($expired) { '  EXPIRED' })"
        Write-Output "  key         $key; $([SignPortPilot.KeyInfo]::Describe($cert.Handle))"
        Write-Output "  usage       $($usage -join ', ')"
        Write-Output "  chain       $($path.Count) issuer(s) found, $(if ($complete) { "root $($current.GetNameInfo('SimpleName', $false))" } else { 'root NOT found' })"
    }
    if (-not $number) { Write-Output 'No certificate with a private key in CurrentUser\My.' }
    Write-Output 'No private key was opened. Whether the provider signs with SHA-256 is only proven by signing.'
}

# ---- what the pilot does differently from the laboratory

function Approve-Preparation {
    param([string]$Certificate)
    # Only the path is returned: everything else the commands say goes to the console.
    Compose exec -T hub curl -sf -o /dev/null --retry 90 --retry-delay 2 --retry-all-errors http://127.0.0.1:8080/health/ready | Out-Host
    Compose cp $Certificate engine:/tmp/signer.cer | Out-Host
    Compose exec -T engine /venv/bin/python /src/tools/pilot/pilot_prepare.py --state /signport/engine-state --storage /signport/storage `
        --evidence /binding --certificate /tmp/signer.cer --document /out/documento-sintetico.pdf --out /tmp/approval | Out-Host
    $approval = Join-Path $lab 'approval'
    if (Test-Path $approval) { Remove-Item $approval -Recurse -Force }
    Compose cp engine:/tmp/approval $approval | Out-Host
    $approval
}

# Replaces the laboratory's: publishes the pilot host, shows what will be signed, and registers only what was approved.
function Register-Host {
    $state = Load-State
    $dotnet = Join-Path $desktop '.dotnet\dotnet.exe'
    Push-Location $desktop
    try {
        Native $dotnet restore tests/SignPort.PilotHost --locked-mode
        Native $dotnet publish tests/SignPort.PilotHost -c Release --no-restore
    }
    finally { Pop-Location }

    $approval = Approve-Preparation "$lab/tls/signer.cer"
    $document = "$lab/documentos/documento-sintetico.pdf"
    $documentSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $document).Hash.ToLowerInvariant()
    $review = @(& $hostExe increment "$approval/approval.pdf" $documentSha "$approval/approval.attrs" "$lab/tls/signer.cer")
    if ($LASTEXITCODE) { throw 'The preparation was not accepted by the pilot host.' }
    Write-Output 'This is everything the signature adds to the test document, besides the empty signature:' | Out-Host
    $review | Out-Host
    Write-Output "Test document: $document (open it and check it is the synthetic one)" | Out-Host
    if ((Read-Host 'Type APROVAR to allow exactly this for this session') -cne 'APROVAR') { throw 'Not approved; nothing was registered.' }
    $value = { param($name) ($review | Where-Object { $_ -match "^$name`: " }) -replace "^$name`: ", '' }

    $lines = @(Compose exec -T hub php artisan signport:installation:show --no-ansi)
    $instance = ($lines | Where-Object { $_ -match '^instance_id ' }) -replace '^instance_id\s+', ''
    $keys = @($lines | Where-Object { $_ -match '^key \S+ active ' } | ForEach-Object { $p = $_ -split '\s+'; '--key'; "$($p[1])=$($p[3])" })
    if (-not $instance -or -not $keys) { throw 'Could not read the installation identity.' }
    & $register -Certificate $state.signer -Document $documentSha -Increment (& $value 'incrementSha256') `
        -Attributes (& $value 'attributesSha256') -InstanceId $instance -Issuer https://localhost -Hours $Hours
    Native $hostExe trust add --issuer https://localhost --instance-id $instance @keys
    Remove-Item $approval -Recurse -Force
}

function Extension-Server {
    Push-Location $extension
    try {
        Native pnpm install --frozen-lockfile
        Native pnpm run gen
        $browser = Find-Browser
        if ($browser) { Start-Process -FilePath $browser -ArgumentList "--user-data-dir=`"$lab\browser-profile`"", '--no-first-run' }
        Write-Output 'Development server of the extension, connected to the pilot host. Keep this window open; Ctrl+C ends it.'
        Write-Output 'In the browser window that just opened: chrome://extensions, developer mode, "Load unpacked", the folder under .output\ printed below.'
        $env:SIGNPORT_PILOT_HOST = '1'
        & pnpm exec wxt -b chrome --mv3
    }
    finally { $env:SIGNPORT_PILOT_HOST = $null; Pop-Location }
}

function Services {
    New-Item -ItemType Directory -Force -Path $binding | Out-Null
    Up
    Accounts
}

function Start-Pilot {
    if (-not $onWindows) { throw 'start is for Windows.' }
    Services
    Set-Up-Desktop
    Health
    Write-Output "Session of $Hours h. Sign in at https://localhost/entrar (passwords above), send $lab\documentos\documento-sintetico.pdf, choose the synthetic certificate, sign."
    Write-Output 'Afterwards, in another window: .\pilot.ps1 collect -File <downloaded PDF>, then .\pilot.ps1 stop.'
    Extension-Server
}

function Status {
    $session = Join-Path $hostData 'session.json'
    if (Test-Path $session) {
        $expires = [datetime]::Parse((Get-Content $session -Raw | ConvertFrom-Json).expiresAt).ToUniversalTime()
        $left = $expires - (Get-Date).ToUniversalTime()
        Write-Output "session $(if ($left.TotalSeconds -gt 0) { "open, $([int]$left.TotalMinutes) min left" } else { 'EXPIRED: run stop' })"
    }
    else { Write-Output 'no session' }
    if ($onWindows) {
        foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') {
            Write-Output "$vendor registration: $(Test-Path "HKCU:\Software\$vendor\NativeMessagingHosts\$hostName")"
        }
    }
    if (Test-Path $stateFile) { Health } else { Write-Output 'services not started' }
}

# The one copy that outlives the pilot: only a PDF the Engine validates, readable by this user only.
function Preserve {
    param([string]$Pdf)
    New-Item -ItemType Directory -Force -Path $preserved | Out-Null
    if ($onWindows) {
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Native icacls $preserved /inheritance:r /grant:r "*${sid}:(OI)(CI)F" /q | Out-Null
    }
    else { Native chmod 700 $preserved }
    $target = Join-Path $preserved "assinado-$(Get-Date -Format 'yyyyMMdd-HHmmss').pdf"
    Copy-Item -LiteralPath $Pdf -Destination $target
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
    if ($hash -ne (Get-FileHash -Algorithm SHA256 -LiteralPath $Pdf).Hash.ToLowerInvariant()) { throw 'The preserved copy differs.' }
    Write-Utf8 "$target.sha256" "$hash`n"
    Set-ItemProperty -LiteralPath $target -Name IsReadOnly -Value $true
    Write-Output "Preserved: $target"
    Write-Output "SHA-256 $hash. Delete the downloaded file yourself: $Pdf"
}

# Everything the pilot created is removed and then looked for again. Only the preserved copy and the evidence stay.
function Stop-Pilot {
    $state = Load-State
    $certificates = @($state.Keys | Where-Object { $_ -like 'trusted_*' } | ForEach-Object { $state[$_] })
    if ($state.signerThumbprint) { $certificates += "My/$($state.signerThumbprint)" }
    $keyName = $state.keyName
    $failure = $null
    try { Down } catch { $failure = "$_" }
    foreach ($path in (Join-Path $lab 'approval'), (Join-Path $lab 'documentos'), (Join-Path $lab 'browser-profile'), $binding) {
        if (Test-Path -LiteralPath $path) { try { [System.IO.Directory]::Delete($path, $true) } catch { } }
    }

    $left = @()
    if ($failure) { $left += $failure }
    foreach ($item in 'approval', 'documentos', 'browser-profile', 'tls', 'hub.env', 'db.env', 'credenciais.txt', 'state.json') {
        if (Test-Path -LiteralPath (Join-Path $lab $item)) { $left += "file $lab\$item (is the pilot browser still open?)" }
    }
    foreach ($item in 'session.json', 'host.json', 'trust.json', 'trust.anchor', "$hostName.json", 'binding') {
        if (Test-Path -LiteralPath (Join-Path $hostData $item)) { $left += "file $hostData\$item" }
    }
    if (& docker ps -aq --filter label=com.docker.compose.project=signport-pilot) { $left += 'containers of signport-pilot' }
    if ($LASTEXITCODE) { $left += 'Docker did not answer: containers not checked' }
    if (& docker volume ls -q --filter label=com.docker.compose.project=signport-pilot) { $left += 'volumes of signport-pilot (Hub key, database, documents)' }
    if ($LASTEXITCODE) { $left += 'Docker did not answer: volumes not checked' }
    if ($onWindows) {
        foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') {
            if (Test-Path "HKCU:\Software\$vendor\NativeMessagingHosts\$hostName") { $left += "$vendor registration" }
        }
        foreach ($entry in $certificates) {
            $store, $thumbprint = $entry -split '/'
            if (Test-Path "Cert:\CurrentUser\$store\$thumbprint") { $left += "certificate $entry" }
        }
        if ($keyName -and [System.Security.Cryptography.CngKey]::Exists($keyName)) { $left += "synthetic signer key $keyName" }
    }
    if ($left) { $left | ForEach-Object { Write-Output "LEFT: $_" }; throw 'Cleanup incomplete.' }
    Write-Output 'VERIFIED: registration, session, trust, binding evidence, certificates, key, containers, volumes and pilot files are gone.'
    if (Test-Path $preserved) { Write-Output "Kept: $preserved" }
    Write-Output "Kept: $lab\evidencias and $hostData\host.log (sanitized)."
}

# CI, without Windows and without a browser: the services, one approval preparation and a signing request made in the
# container. No host runs here.
function Rehearse {
    if ($onWindows) { throw 'rehearse is for CI.' }
    Services
    $request = @(
        'openssl req -new -newkey rsa:2048 -nodes -keyout /tmp/signer.key -subj /CN=lab -out /tmp/signer.csr 2>/dev/null',
        '/venv/bin/python /src/tools/lab/lab_pki.py issue --state /signport/engine-state --csr /tmp/signer.csr --out /tmp/signer.cer',
        'rm /tmp/signer.key'
    ) -join ' && '
    Compose exec -T engine sh -c $request
    Compose cp engine:/tmp/signer.cer "$lab/tls/signer.cer"
    $approval = Approve-Preparation "$lab/tls/signer.cer"
    foreach ($name in 'approval.pdf', 'approval.attrs') {
        if (-not (Test-Path (Join-Path $approval $name))) { throw "the approval step did not give $name" }
    }
    if (Get-ChildItem $binding) { throw 'the approval step left evidence behind' }
    Write-Output 'Rehearsal of the pilot services passed.'
}

function Collect-Pilot {
    if (-not $File -or -not (Test-Path -LiteralPath $File)) { throw 'Give the downloaded file: pilot.ps1 collect -File <pdf>' }
    $script:Pdf = $File
    Collect          # fails when the Engine does not validate the file, so nothing invalid is preserved
    Preserve $File
}

switch ($Action) {
    'eligibility' { Eligibility }
    'start' { Start-Pilot }
    'status' { Status }
    'collect' { Collect-Pilot }
    'stop' { Stop-Pilot }
    'services' { Services }
    'rehearse' { Rehearse }
}
