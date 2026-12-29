# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# The pilot of ADR-0025 on Windows 11, synthetic data only. See README.md. Nothing here uses a real certificate.
#   .\pilot.ps1 eligibility | start [-Hours 1..4] [-SignerKey cng|capi] | status | collect [-File PDF] | stop
#   -SignerKey capi: the synthetic signer's key is asked from the legacy provider of type 1, as an imported A1 often is.
#   .\pilot.ps1 basis        can the official ICP-Brasil basis be provisioned today? No certificate, nothing kept.
#   -Basis official: the Engine on the official basis instead of the synthetic one. "rehearse" uses it to see a
#   synthetic certificate refused.
#   authorize -Certificate N [-ValidHours 1..72]: N as "eligibility" lists it. Makes the private half of the authorization
#   of ADR-0025 on this machine and shows the public one, for a reviewed commit. It signs nothing and opens no key.
#   start -Basis official -Hours 1: the one real certificate that commit authorizes. Refused, here and in the host, while
#   its line in PilotRestrictions.cs is empty, and from a commit that is not in main.
#   conclude: after "stop", with the evidence collected and checked: removes the private half for good.
#   "services" and "rehearse" are the parts that also run without Windows, for CI.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('eligibility', 'start', 'status', 'collect', 'stop', 'authorize', 'conclude', 'basis', 'services', 'rehearse', 'functions')]
    [string]$Action,
    [string]$File,
    [ValidateRange(1, 4)][int]$Hours = 2,
    [ValidateSet('cng', 'capi')][string]$SignerKey = 'cng',
    [ValidateSet('synthetic', 'official')][string]$Basis = 'synthetic',
    [int]$Certificate,
    [ValidateRange(1, 72)][int]$ValidHours = 72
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
# What the laboratory's messages tell the person to run: "<this> down" is "stop" here.
$labCommand = 'pilot.ps1'
$recoverHint = 'Close the pilot browser, start Docker Desktop and run "pilot.ps1 stop" again.'
# Written when the pilot creates its folder: only a folder that carries it is emptied by "stop".
$marker = Join-Path $lab '.signport-pilot'
$hostExe = Join-Path $desktop 'tests\SignPort.PilotHost\bin\Release\campaign\SignPort.PilotHost.exe'
# Every copy that a build leaves, not only the published one.
$hostBuilds = @('bin\Release', 'obj\Release', 'bin\Debug', 'obj\Debug' | ForEach-Object { Join-Path $desktop "tests\SignPort.PilotHost\$_" })
# The private half of an authorization, protected by DPAPI, and the mark of its one use (PilotAuthorizationFiles.cs).
$authorization = @('authorization.dat', 'authorization.spent' | ForEach-Object { Join-Path $hostData $_ })
$register = Join-Path $desktop 'tests\SignPort.PilotHost\register-pilot-host.ps1'
$composeFiles = @('-p', 'signport-pilot', '-f', (Join-Path $root 'tools\lab\compose.yaml'), '-f', (Join-Path $PSScriptRoot 'compose.yaml'))
$preserved = Join-Path $userHome 'signport-pilot-preservado'

# ---- eligibility: public data and store metadata only. No private key is opened and nothing is downloaded.

# The issuers of a certificate in the local stores, nearest first: a path to look at, not a validation. When two
# authorities share a name, the key identifier the certificate carries tells which one signed it.
function Find-Issuers {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    $known = foreach ($name in 'CA', 'Root') {
        foreach ($location in 'CurrentUser', 'LocalMachine') { Get-ChildItem "Cert:\$location\$name" }
    }
    $path = @(); $current = $Certificate
    while ($path.Count -lt 8 -and $current.Subject -ne $current.Issuer) {
        $named = @($known | Where-Object { $_.Subject -eq $current.Issuer })
        $wanted = @($current.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.35' })[0]
        if ($wanted) {
            $wanted = [BitConverter]::ToString($wanted.RawData) -replace '-', ''
            $named = @($named | Where-Object {
                    $own = @($_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' })[0]
                    -not $own -or $wanted.Contains($own.SubjectKeyIdentifier)
                })
        }
        if (-not $named) { break }
        $current = $named[0]
        $path += $current
    }
    $path
}

# A self-signed certificate's issuer is its holder: that name is a person's or an address.
function Get-ShownIssuer { param($Certificate)
    if ($Certificate.Subject -eq $Certificate.Issuer) { 'self-signed (name withheld)' } else { $Certificate.GetNameInfo('SimpleName', $true) }
}

function Eligibility {
    if (-not $onWindows) { throw 'eligibility is for Windows.' }
    Add-LabKeyInfo
    $number = 0
    foreach ($cert in @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey })) {
        $number++
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
        $key = if ($rsa) { "RSA $($rsa.KeySize)" } else { 'not RSA' }
        $path = @(Find-Issuers $cert)
        $current = if ($path) { $path[-1] } else { $cert }
        $complete = $current.Subject -eq $current.Issuer
        $usage = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' } | ForEach-Object { $_.KeyUsages })
        $expired = $cert.NotAfter -lt (Get-Date)
        # The holder's name, the fingerprint and the serial number are never written.
        Write-Output "certificate $number"
        $selfSigned = $cert.Subject -eq $cert.Issuer
        Write-Output "  issuer      $(Get-ShownIssuer $cert)"
        Write-Output "  valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))$(if ($expired) { '  EXPIRED' })"
        $recorded = [SignPortLab.KeyInfo]::Read($cert.Handle)
        $provider = if (-not $recorded.Provider) { 'not recorded' }
            else { "$(if ($recorded.Type) { "CAPI type $($recorded.Type)" } else { 'CNG' }), $($recorded.Provider)" }
        Write-Output "  key         $key; $provider"
        Write-Output "  usage       $($usage -join ', ')"
        Write-Output "  chain       $($path.Count) issuer(s) found, $(if ($selfSigned) { 'none' } elseif ($complete) { "root $($current.GetNameInfo('SimpleName', $false))" } else { 'root NOT found' })"
        # The product's own rules (CertificateCatalog), and a chain that can be assembled from the local stores.
        $reasons = @()
        if ($expired) { $reasons += 'expired' }
        if ($cert.NotBefore -gt (Get-Date)) { $reasons += 'not yet valid' }
        if (-not $rsa -or $rsa.KeySize -lt 2048) { $reasons += 'the key is not RSA of 2048 bits or more' }
        if ($usage.Count -and "$usage" -notmatch 'DigitalSignature|NonRepudiation') { $reasons += 'the key usage does not allow a signature' }
        if (-not $complete) { $reasons += 'intermediates or root missing: install the chain of the issuing authority' }
        Write-Output "  pilot       $(if ($reasons) { "NOT compatible: $($reasons -join '; ')" } else { 'compatible' })"
        if ($provider -like 'CAPI*') {
            Write-Output '  note        legacy CAPI provider: the product opens it through Windows, but only a signature proves SHA-256.'
        }
    }
    if (-not $number) { Write-Output 'No certificate with a private key in CurrentUser\My.' }
    Write-Output 'No private key was opened. Whether the provider signs with SHA-256 is only proven by signing.'
}

# ---- what the pilot does differently from the laboratory

# The public certificates of the issuers, from the Windows stores to files. No private key is involved.
function Export-Chain {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate, [string]$Folder)
    $issuers = @(Find-Issuers $Certificate)
    if (-not $issuers -or $issuers[-1].Subject -ne $issuers[-1].Issuer) { throw 'The chain is not complete in the Windows stores.' }
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    for ($i = 0; $i -lt $issuers.Count; $i++) {
        $file = Join-Path $Folder "issuer-$i.cer"
        [System.IO.File]::WriteAllBytes($file, $issuers[$i].RawData)
        $file
    }
}

function Get-Sha256 { param([byte[]]$Bytes)
    $hash = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($hash.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $hash.Dispose() }
}

# The host's own lock, read from the source it is built from, only to know whether it is empty. Which certificate it
# opens for is the host's answer (Test-Authorized): the check is written once.
$restrictions = Join-Path $desktop 'tests\SignPort.PilotHost\PilotRestrictions.cs'
function Get-Commitment {
    $found = [regex]::Matches((Get-Content -Raw -LiteralPath $restrictions), 'AuthorizedCommitment => "([0-9a-f]{64})?";')
    if ($found.Count -ne 1) { throw 'The lock of the pilot host was not found.' }
    $found[0].Groups[1].Value
}

# The lock may come only from main, where the review and the CI are, and be the one that is there now: closing it in main
# closes it here.
function Assert-Integrated {
    $origin = & git -C $root remote get-url origin
    if ("$origin" -notmatch '^(https://github\.com/|git@github\.com:)lucasmazevedo/signport(\.git)?/?$') { throw 'origin is not the repository of SignPort.' }
    Native git -C $root fetch --quiet origin main
    & git -C $root merge-base --is-ancestor HEAD FETCH_HEAD
    if ($LASTEXITCODE) { throw 'This commit is not in main: a real certificate is used only from an integrated commit.' }
    & git -C $root diff --quiet HEAD FETCH_HEAD -- apps/desktop tools/pilot tools/lab
    if ($LASTEXITCODE) { throw 'main has another version of the pilot: update this clone.' }
    if (& git -C $root status --porcelain) { throw 'The clone has changes: use a clean one.' }
    Write-Host "Integrated commit $(& git -C $root rev-parse HEAD)"
}

function Publish-Host {
    if ($script:hostPublished) { return }
    $dotnet = Join-Path $desktop '.dotnet\dotnet.exe'
    Push-Location $desktop
    try {
        Native $dotnet restore tests/SignPort.PilotHost --locked-mode | Out-Host
        Native $dotnet publish tests/SignPort.PilotHost -c Release --no-restore | Out-Host
    }
    finally { Pop-Location }
    $script:hostPublished = $true
}

# The host is asked about a public certificate on its standard input: a command line is read by any other program, and a
# file would stay behind in a run cut off.
function Invoke-HostOn {
    param($Certificate, [string]$Command, [string[]]$More = @())
    # Windows PowerShell turns redirected native warnings into errors under 'Stop'.
    $ErrorActionPreference = 'Continue'
    $OutputEncoding = [System.Text.Encoding]::ASCII
    # A host that does not start leaves this, and not the code of the command before it.
    $global:LASTEXITCODE = -1
    [Convert]::ToBase64String($Certificate.RawData) | & $hostExe $Command @More 2>$null
}
# 0 is yes and 3 is no. Anything else is a failure, never an answer.
function Test-Authorized { param($Certificate)
    $null = Invoke-HostOn $Certificate 'authorized'
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) { throw "The pilot host did not answer ($LASTEXITCODE)." }
    $LASTEXITCODE -eq 0
}

# Authorizing is not using: this makes the two halves and stops. What it shows opens nothing until a reviewed commit with
# it is in main, and then only with the half that stays here.
function Authorize {
    if (-not $onWindows) { throw 'authorize is for Windows.' }
    if (@($authorization | Where-Object { Test-Path -LiteralPath $_ })) { throw 'There is already an authorization on this machine. "conclude" removes it.' }
    $all = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey })
    if ($Certificate -lt 1 -or $Certificate -gt $all.Count) { throw 'authorize takes -Certificate N, as "eligibility" lists them.' }
    $cert = $all[$Certificate - 1]
    if (Test-LabMarker $cert) { throw 'A synthetic certificate needs no authorization.' }
    if ($cert.NotAfter -lt (Get-Date) -or $cert.NotBefore -gt (Get-Date)) { throw 'That certificate is not in its validity period.' }
    # What is shown must tell it apart, or the person confirms one and authorizes the other.
    $alike = @($all | Where-Object { (Get-ShownIssuer $_) -eq (Get-ShownIssuer $cert) -and $_.NotAfter.Date -eq $cert.NotAfter.Date })
    if ($alike.Count -ne 1) { throw 'Another certificate here has the same issuer and the same validity: which one this is cannot be shown. Nothing was made.' }
    Write-Host 'This authorization is for one certificate, one signature and this machine:'
    Write-Host "  issuer      $(Get-ShownIssuer $cert)"
    Write-Host "  valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))"
    Write-Host "  ends        $ValidHours h from now"
    if ((Read-Host 'Type AUTORIZAR to make it') -cne 'AUTORIZAR') { throw 'Not confirmed; nothing was made.' }
    try {
        Publish-Host
        $said = @(Invoke-HostOn $cert 'authorize' @("$ValidHours"))
        if ($LASTEXITCODE -or $said.Count -ne 2) { throw 'The authorization was not made.' }
        $said
        Write-Host 'These two lines are public and name nobody. The other half stays in this Windows, protected for your user.'
    }
    finally { $hostBuilds | ForEach-Object { Remove-Folder $_ }; $script:hostPublished = $false }
}

# In the place where the bytes are. A solid-state disk or a backup may keep the old ones, which are still under DPAPI.
function Clear-File { param([string]$path)
    $file = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write)
    try { if ($file.Length) { $zeros = New-Object byte[] ([int]$file.Length); $file.Write($zeros, 0, $zeros.Length); $file.Flush($true) } } finally { $file.Dispose() }
}

# The secret first and the mark of use last: cut off in between, what is left is a mark without a secret.
function Remove-Authorization {
    foreach ($file in $authorization) {
        if (-not (Test-Path -LiteralPath $file)) { continue }
        Clear-File $file
        [System.IO.File]::Delete($file)
        if (Test-Path -LiteralPath $file) { throw "$file was not removed." }
    }
}

# Apart from "stop", which may be repeated or may come before a second try: only the person knows that the pilot is over.
function Conclude {
    if (Test-Path -LiteralPath $stateFile) { throw 'The pilot is still set up. Run "stop" first.' }
    if (-not @($authorization | Where-Object { Test-Path -LiteralPath $_ })) { Write-Output 'There is no authorization on this machine.'; return }
    Write-Host 'After this nobody, you included, can show which certificate the public commit authorized.'
    Write-Host 'First: the signed PDF preserved, its SHA-256 checked, the answer of VALIDAR kept, and the lock closed in main.'
    if ((Read-Host 'Type CONCLUIR to remove it for good') -cne 'CONCLUIR') { throw 'Not confirmed; it was kept.' }
    Remove-Authorization
    Write-Output 'VERIFIED: the private half of the authorization is gone.'
}

# The certificate of the session, from public data: no private key is opened. On the official basis, the authorized one
# and no other; on the synthetic basis, the one the laboratory has just installed.
function Get-SessionCertificate {
    if ($Basis -eq 'official') {
        if (-not (Get-Commitment)) { throw 'Refused: a real certificate needs the separate authorization of ADR-0025, and this version is locked.' }
        Publish-Host
        $cert = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey -and (Test-Authorized $_) })[0]
        if (-not $cert) { throw 'The authorized certificate is not in this Windows, or its authorization ended, was used, or is not complete here.' }
        if (Test-LabMarker $cert) { throw 'The official basis accepts no synthetic certificate.' }
    }
    else {
        $wanted = (Load-State).signer
        $cert = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { (Get-Sha256 $_.RawData) -eq $wanted })[0]
        if (-not $cert) { throw 'The synthetic certificate is not in this Windows.' }
        if (-not (Test-LabMarker $cert)) { throw 'A real certificate is used on the official basis only.' }
    }
    if (-not $cert.HasPrivateKey) { throw 'That certificate has no private key in this Windows.' }
    if ($cert.NotAfter -lt (Get-Date) -or $cert.NotBefore -gt (Get-Date)) { throw 'That certificate is not in its validity period.' }
    $cert
}

# The laboratory's step issues and installs a synthetic signer. Either way, from here on the certificate is one that is
# already in Windows, found by its fingerprint, and its issuers come from the Windows stores.
${function:Issue-LabSigner} = ${function:Issue-Signer}
function Issue-Signer {
    if ($Basis -ne 'official') { Issue-LabSigner }
    $cert = Get-SessionCertificate
    if ($Basis -eq 'official') {
        Add-LabKeyInfo
        $recorded = [SignPortLab.KeyInfo]::Read($cert.Handle)
        Write-Host 'The certificate this session will use, and no other:'
        Write-Host "  issuer      $(Get-ShownIssuer $cert)"
        Write-Host "  valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))"
        Write-Host "  key         $(if ($recorded.Type) { "CAPI type $($recorded.Type)" } else { 'CNG' }), $($recorded.Provider)"
        if ((Read-Host 'Type USAR to go on with it') -cne 'USAR') { throw 'Not confirmed.' }
        # Only the fingerprint: nothing here makes the cleanup think the pilot installed it.
        $state = Load-State
        $state.signer = Get-Sha256 $cert.RawData
        Save-State $state
    }
    [System.IO.File]::WriteAllBytes("$lab/tls/signer.cer", $cert.RawData)
    $null = Export-Chain $cert "$lab/tls/issuers"
}

# The certificates with a key that were in Windows before the pilot added anything, and which key each one points to. In a
# file of its own, which only a cleanup that found all of them removes.
$inventory = Join-Path $lab 'inventario.txt'
function Read-Inventory {
    Add-LabKeyInfo
    foreach ($cert in @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey })) {
        $key = [SignPortLab.KeyInfo]::Read($cert.Handle)
        Get-Sha256 ([System.Text.Encoding]::UTF8.GetBytes("$($cert.Thumbprint)|$($key.Type)|$($key.Provider)|$($key.Container)"))
    }
}
function Save-Inventory {
    if (-not (Test-Path -LiteralPath $inventory)) { Write-Whole $inventory ("$(@(Read-Inventory) -join "`n")`n") }
}
function Test-Inventory {
    if (-not (Test-Path -LiteralPath $inventory)) { return }
    if (-not (Get-Item -LiteralPath $inventory).Length) { "$inventory is empty: what was in Windows before the pilot was not recorded. Check your certificates, then delete it by hand"; return }
    $now = @(Read-Inventory)
    $before = @(Get-Content -LiteralPath $inventory | Where-Object { $_ })
    $missing = @($before | Where-Object { $now -notcontains $_ }).Count
    if ($missing) { "$missing of the $($before.Count) certificates that were in Windows before the pilot: missing, or with another key. The pilot removes only what it created; $inventory is kept until this is explained" }
}

# Only processes started on the pilot's own profile folder: a personal browser has another one, or names none.
function Get-PilotBrowser {
    $folder = [regex]::Escape((Join-Path $lab 'browser-profile'))
    Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine -match "--user-data-dir=`"?$folder`"?(\s|$)" }
}
function Stop-PilotBrowser {
    $running = @(Get-PilotBrowser)
    if (-not $running) { return }
    Write-Output 'Closing the browser of the pilot (its own profile only).'
    foreach ($one in $running) { try { $null = (Get-Process -Id $one.ProcessId).CloseMainWindow() } catch { } }
    for ($i = 0; $i -lt 10 -and @(Get-PilotBrowser); $i++) { Start-Sleep -Milliseconds 500 }
    # Asked again right before: a process number may have been given to another program.
    foreach ($one in @(Get-PilotBrowser)) { Stop-Process -Id $one.ProcessId -Force -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 10 -and @(Get-PilotBrowser); $i++) { Start-Sleep -Milliseconds 500 }
}

# The official basis is provisioned inside the pilot's own volume, and the Engine starts again on it. It fails, and the
# pilot with it, when what is published today is not what the repository pins or is not in force.
function Use-OfficialBasis {
    Compose exec -T engine /venv/bin/python /src/tools/pilot/pilot_official.py /signport/engine-state/official
    $script:composeFiles += @('-f', (Join-Path $PSScriptRoot 'compose.official.yaml'))
    Compose up -d --no-deps --force-recreate engine
    $state = Load-State
    $state.basis = 'official'
    Save-State $state
}

function Approve-Preparation {
    param([string]$Certificate, [string[]]$Chain = @())
    # Only the path is returned: everything else the commands say goes to the console.
    Compose exec -T hub curl -sf -o /dev/null --retry 90 --retry-delay 2 --retry-all-errors http://127.0.0.1:8080/health/ready | Out-Host
    Compose cp $Certificate engine:/tmp/signer.cer | Out-Host
    $issuers = @()
    foreach ($file in $Chain) {
        $issuers += "/tmp/issuer-$($issuers.Count).cer"
        Compose cp $file "engine:$($issuers[-1])" | Out-Host
    }
    if ($issuers) { $issuers = @('--chain') + $issuers }
    # What it says on stderr is the reason: kept, so that a refusal is told apart from any other failure.
    $said = & {
        $ErrorActionPreference = 'Continue'
        & docker compose @composeFiles exec -T engine /venv/bin/python /src/tools/pilot/pilot_prepare.py `
            --state /signport/engine-state --storage /signport/storage --evidence /binding --certificate /tmp/signer.cer `
            --document /out/documento-sintetico.pdf --out /tmp/approval @issuers 2>&1 | ForEach-Object { "$_" }
    }
    if ($LASTEXITCODE) { throw "The preparation failed. $($said -join ' ')" }
    $approval = Join-Path $lab 'approval'
    if (Test-Path $approval) { Remove-Item $approval -Recurse -Force }
    Compose cp engine:/tmp/approval $approval | Out-Host
    $approval
}

# Replaces the laboratory's: publishes the pilot host, shows what will be signed, and registers only what was approved.
function Register-Host {
    $state = Load-State
    Publish-Host

    $approval = Approve-Preparation "$lab/tls/signer.cer" @(Get-ChildItem "$lab/tls/issuers" | Sort-Object Name | ForEach-Object { $_.FullName })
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

function Protect-Folder {
    param([string]$Path)
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    if ($onWindows) {
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Native icacls $Path /inheritance:r /grant:r "*${sid}:(OI)(CI)F" /q | Out-Null
    }
    else { Native chmod 700 $Path }
}

function Services {
    if ($onWindows -and $Basis -eq 'official') {
        if (Get-Commitment) { Assert-Integrated }
        $null = Get-SessionCertificate
    }
    if ((Test-Path -LiteralPath $lab) -and -not (Test-Path -LiteralPath $marker) -and (Get-ChildItem -LiteralPath $lab -Force)) {
        throw "$lab exists and the pilot did not create it. Move it elsewhere first."
    }
    New-Item -ItemType Directory -Force -Path $lab, $binding | Out-Null
    Write-Utf8 $marker "pilot`n"
    Up
    # The evidence names the signer's fingerprint: only this user reads it.
    Protect-Folder (Join-Path $lab 'evidencias')
    Accounts
    if ($Basis -eq 'official') { Use-OfficialBasis }
}

function Start-Pilot {
    if (-not $onWindows) { throw 'start is for Windows.' }
    if ($Basis -eq 'official') {
        # Before anything starts: a certificate this version refuses costs nothing.
        if (Get-Commitment) { Assert-Integrated }
        $null = Get-SessionCertificate
        # Its revocation is checked when the session opens and again on the signed file: keep the interval short.
        if ($Hours -gt 1) { throw 'With a real certificate the session lasts one hour at most: -Hours 1.' }
    }
    try {
        Services
        Save-Inventory
        Set-Up-Desktop
        Health
    }
    catch {
        Write-Host 'The pilot did not start. Run ".\pilot.ps1 stop" before trying again.'
        throw
    }
    Write-Output "Session of $Hours h. Sign in at https://localhost/entrar (passwords above), send $lab\documentos\documento-sintetico.pdf, choose the $(if ($Basis -eq 'official') { 'certificate you confirmed' } else { 'synthetic certificate' }), sign."
    Write-Output 'Afterwards, in another window: .\pilot.ps1 collect. Then close the pilot browser, press Ctrl+C here, and .\pilot.ps1 stop.'
    Extension-Server
}

function Status {
    $session = Join-Path $hostData 'session.json'
    if (Test-Path $session) {
        # Text in Windows PowerShell, already a date in PowerShell 7: the cast takes both.
        $expires = ([datetime](Get-Content $session -Raw | ConvertFrom-Json).expiresAt).ToUniversalTime()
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
    Protect-Folder $preserved
    $target = Join-Path $preserved "assinado-$(Get-Date -Format 'yyyyMMdd-HHmmss').pdf"
    Copy-Item -LiteralPath $Pdf -Destination $target
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
    if ($hash -ne (Get-FileHash -Algorithm SHA256 -LiteralPath $Pdf).Hash.ToLowerInvariant()) { throw 'The preserved copy differs.' }
    Write-Utf8 "$target.sha256" "$hash`n"
    Set-ItemProperty -LiteralPath $target -Name IsReadOnly -Value $true
    Write-Output "Preserved: $target"
    Write-Output "SHA-256 $hash. Delete the downloaded file yourself: $File"
}

# Everything the pilot created is removed and then looked for again. Only the preserved copy and the evidence stay.
function Remove-Folder { param([string]$path)
    # A closed browser lets go of its files a moment later.
    for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $path); $i++) {
        if ($i) { Start-Sleep -Milliseconds 500 }
        try { [System.IO.Directory]::Delete($path, $true) } catch { }
    }
}

function Stop-Pilot {
    # Nothing is removed from a folder the pilot did not create.
    if ((Test-Path -LiteralPath $lab) -and -not (Test-Path -LiteralPath $marker) -and (Get-ChildItem -LiteralPath $lab -Force)) {
        throw "$lab exists and the pilot did not create it: nothing was removed."
    }
    $known = $false
    $state = @{}
    if (Test-Path $stateFile) {
        try { $state = Load-State; $known = $true }
        catch {
            Move-Item -LiteralPath $stateFile -Destination "$stateFile.unreadable" -Force
            Write-Output 'state.json cannot be read; kept as state.json.unreadable.'
        }
    }
    $certificates = @($state.Keys | Where-Object { $_ -like 'trusted_*' } | ForEach-Object { $state[$_] })
    if ($state.signerThumbprint) { $certificates += "My/$($state.signerThumbprint)" }
    $keyName = $state.keyName
    $ours = Test-Path -LiteralPath $marker
    $failure = @()
    if ($onWindows -and $ours) { try { Stop-PilotBrowser } catch { $failure += "browser of the pilot: $_" } }
    try { Down } catch { $failure += "$_" }
    $synthetic = Join-Path $lab 'documentos\documento-sintetico.pdf'
    if ($ours) {
        # collect.pdf stays behind when a window is closed during "collect".
        foreach ($file in $synthetic, (Join-Path $lab 'collect.pdf'), "$inventory.new") { if (Test-Path -LiteralPath $file) { [System.IO.File]::Delete($file) } }
        foreach ($path in (Join-Path $lab 'approval'), (Join-Path $lab 'browser-profile'), $binding) { Remove-Folder $path }
        $documents = Join-Path $lab 'documentos'
        if ((Test-Path -LiteralPath $documents) -and -not (Get-ChildItem -LiteralPath $documents -Force)) { [System.IO.Directory]::Delete($documents) }
    }

    # The built host goes too, and with it whatever the lock said when it was compiled. It is inside the repository, so it
    # needs no marker.
    $hostBuilds | ForEach-Object { Remove-Folder $_ }

    $left = @()
    $left += $failure
    foreach ($item in 'approval', 'documentos', 'browser-profile', 'collect.pdf', 'tls', 'hub.env', 'db.env', 'credenciais.txt', 'state.json', 'state.json.new', 'inventario.txt.new') {
        if (Test-Path -LiteralPath (Join-Path $lab $item)) { $left += "file $lab\$item (is the pilot browser still open?)" }
    }
    if (Test-Path -LiteralPath "$stateFile.unreadable") { $left += "file $stateFile.unreadable: look for synthetic certificates with lab.ps1 recover, then delete it by hand" }
    foreach ($item in 'session.json', 'host.json', 'trust.json', 'trust.anchor', "$hostName.json", 'binding') {
        if (Test-Path -LiteralPath (Join-Path $hostData $item)) { $left += "file $hostData\$item" }
    }
    foreach ($path in $hostBuilds) { if (Test-Path -LiteralPath $path) { $left += "the compiled host in $path" } }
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
        try { if ($keyName -and (Test-LabKey $keyName)) { $left += "synthetic signer key $keyName" } }
        catch { $left += "synthetic signer key $keyName (could not be checked)" }
        $inventoried = Test-Path -LiteralPath $inventory
        $left += @(Test-Inventory)
    }
    if ($left) { $left | ForEach-Object { Write-Output "LEFT: $_" }; throw 'Cleanup incomplete.' }
    Write-Output 'VERIFIED: registration, session, trust, binding evidence, containers, volumes and pilot files are gone.'
    if ($known) { Write-Output 'VERIFIED: the certificates and the signer key the pilot recorded are gone.' }
    else {
        Write-Output 'NOT CHECKED: certificates and signer key, because there is no record of what was installed.'
        if ($onWindows) { @(Find-LabLeftovers) | ForEach-Object { Write-Output "  synthetic certificate present: $($_.Entry)  (lab.ps1 recover asks before removing)" } }
    }
    if ($inventoried) {
        [System.IO.File]::Delete($inventory)
        Write-Output 'VERIFIED: every certificate that was in Windows before the pilot is still there, with the same key reference.'
    }
    elseif ($onWindows) { Write-Output 'NOT CHECKED: the certificates that were there before, because there is no inventory (already checked, or never taken).' }
    if (Test-Path $preserved) { Write-Output "Kept: $preserved" }
    if (@($authorization | Where-Object { Test-Path -LiteralPath $_ })) { Write-Output 'Kept: the private half of the authorization, until "conclude".' }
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
    if ($Basis -eq 'official') {
        $refused = $false
        try { $null = Approve-Preparation "$lab/tls/signer.cer" @("$lab/tls/intermediate.cer", "$lab/tls/root.cer") }
        catch {
            if ("$_" -notmatch 'the certificate is (invalid|indeterminate) for this Engine') { throw }
            $refused = $true
        }
        if (-not $refused) { throw 'the official basis accepted a synthetic certificate' }
        Compose exec -T hub curl -sf -o /dev/null http://127.0.0.1:8080/health/ready
        if (Get-ChildItem $binding) { throw 'the refused step left evidence behind' }
        Write-Output 'Rehearsal on the official basis passed: the Engine is ready on it and refuses a synthetic certificate.'
        return
    }
    $approval = Approve-Preparation "$lab/tls/signer.cer"
    foreach ($name in 'approval.pdf', 'approval.attrs') {
        if (-not (Test-Path (Join-Path $approval $name))) { throw "the approval step did not give $name" }
    }
    if (Get-ChildItem $binding) { throw 'the approval step left evidence behind' }
    Write-Output 'Rehearsal of the pilot services passed.'
}

# The newest PDF downloaded since the pilot started, shown to the person before it is used.
function Find-Download {
    $started = (Load-State).started
    if (-not $started) { return $null }
    $found = Get-ChildItem -LiteralPath (Join-Path $userHome 'Downloads') -Filter *.pdf -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTimeUtc -gt ([datetime]$started).ToUniversalTime() } |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if (-not $found) { return $null }
    if ((Read-Host "Use $($found.FullName)? Enter for yes, N for no") -ne '') { return $null }
    $found.FullName
}

# Whether the Engine accepts today's official LPA, in a throwaway container: the condition to integrate new pins and to
# rehearse with the official basis. No certificate is involved and nothing is kept.
function Official-Basis {
    $image = 'python:3.13.18-slim-trixie'
    $run = 'pip install -q --root-user-action=ignore uv==0.13.10 && cd /src/apps/engine && uv sync --locked -q && /venv/bin/python /src/tools/pilot/pilot_official.py /tmp/official'
    & docker run --rm -e UV_PROJECT_ENVIRONMENT=/venv -v "${root}:/src:ro" $image sh -c $run
    if ($LASTEXITCODE) { throw 'The official basis cannot be provisioned with what is published and pinned today.' }
}

function Collect-Pilot {
    if (-not $File) { $script:File = Find-Download }
    if (-not $File -or -not (Test-Path -LiteralPath $File)) { throw 'Give the downloaded file: pilot.ps1 collect -File <pdf>' }
    # One copy is validated and preserved: the downloaded file may change in between.
    $staged = Join-Path $lab 'collect.pdf'
    Copy-Item -LiteralPath $File -Destination $staged -Force
    try {
        $script:Pdf = $staged
        Collect          # fails when the Engine does not validate the file, so nothing invalid is preserved
        Preserve $staged
    }
    finally { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue }
}

switch ($Action) {
    'eligibility' { Eligibility }
    'start' { Start-Pilot }
    'status' { Status }
    'collect' { Collect-Pilot }
    'stop' { Stop-Pilot }
    'authorize' { Authorize }
    'conclude' { Conclude }
    'basis' { Official-Basis }
    'services' { Services }
    'rehearse' { Rehearse }
    'functions' { }
}
