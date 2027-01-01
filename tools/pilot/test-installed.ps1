# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# CI test, on a disposable Windows runner, of how the pilot takes a certificate that is already in Windows and of what
# its cleanup may touch. No service runs here and nothing is installed into Root.
if ($env:CI -ne 'true' -or $env:OS -ne 'Windows_NT') { throw 'For a disposable Windows CI runner only.' }
. (Join-Path $PSScriptRoot 'pilot.ps1') functions

function Assert { param([bool]$condition, [string]$what) if (-not $condition) { throw "FAILED: $what" } Write-Output "ok: $what" }
function Refusal { param([scriptblock]$of) try { $null = & $of; '' } catch { "$_" } }
function Sha { param($cert) Get-Sha256 $cert.RawData }

# One folder per run: the two PowerShells run this one after the other.
$lab = Join-Path $env:RUNNER_TEMP "pilot-installed-test-$PID"
$stateFile = Join-Path $lab 'state.json'
$register = Join-Path $lab 'none.ps1'
$inventory = Join-Path $lab 'inventario.txt'
$marker = Join-Path $lab '.signport-pilot'
$hostData = Join-Path $lab 'host-data'
$binding = Join-Path $hostData 'binding'
$hostBuilds = @(Join-Path $lab 'build')
# No service here: what "stop" does around them is what is under test.
function Down { Remove-Desktop; Remove-Folder "$lab/tls"; if (Test-Path $stateFile) { [System.IO.File]::Delete($stateFile) } }
function docker { $global:LASTEXITCODE = 0 }
New-Item -ItemType Directory -Force -Path "$lab/tls" | Out-Null

# A synthetic authority in CA, and the laboratory's signer issued by it, for each kind of key.
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
$sha256 = [System.Security.Cryptography.HashAlgorithmName]::SHA256
$pkcs1 = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
$request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=Pilot test authority, OU=SIGNPORT-SYNTHETIC', $rsa, $sha256, $pkcs1)
$request.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($true, $false, 0, $true)))
$authority = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1), [DateTimeOffset]::UtcNow.AddDays(1))
[System.IO.File]::WriteAllBytes("$lab\authority.cer", $authority.RawData)
$authorityEntry = Add-LabCertificate 'CA' "$lab\authority.cer"

# Standing for the person's certificate: everything right but the marker.
$personal = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My -Subject 'CN=Pessoa de Teste' -KeyAlgorithm RSA -KeyLength 2048
$there = { (Test-Path "Cert:\CurrentUser\My\$($personal.Thumbprint)") -and (Get-Item "Cert:\CurrentUser\My\$($personal.Thumbprint)").HasPrivateKey }

function Assert-Integrated { }          # main has no such commit yet; test-authorization.ps1 asks the real one
function Publish-Host { }
$browsers = ${function:Get-PilotBrowser}
function Issue-LabSigner {
    $state = Load-State
    $state.keyName = "$prefix$([guid]::NewGuid().ToString('N'))"
    $pem = New-LabKeyRequest $state.keyName
    Assert ($pem -match 'BEGIN') 'a key is made' | Out-Host
    $key = if ($prefix -eq $LabCapiPrefix) { Open-LabCapiKey $state.keyName 'UseExistingKey' }
        else { New-Object System.Security.Cryptography.RSACng([System.Security.Cryptography.CngKey]::Open($state.keyName)) }
    $leaf = (New-Object System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Signer, OU=SIGNPORT-SYNTHETIC", $key, $sha256, $pkcs1)).Create(
        $authority, [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1), [guid]::NewGuid().ToByteArray())
    [System.IO.File]::WriteAllBytes("$lab/tls/issued.cer", $leaf.RawData)
    $signer = Install-LabSigner "$lab/tls/issued.cer" $state.keyName
    $state.signer = $signer.sha256; $state.signerThumbprint = $signer.thumbprint
    Save-State $state
}

try {
    foreach ($prefix in $LabKeyPrefix, $LabCapiPrefix) {
        Save-State @{ started = 'x' }
        $script:Basis = 'synthetic'
        Issue-Signer
        $state = Load-State
        $written = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2("$lab/tls/signer.cer")
        Assert ((Sha $written) -eq $state.signer) "$prefix the signer is taken from Windows by its fingerprint"
        $issuers = @(Get-ChildItem "$lab/tls/issuers")
        Assert ($issuers.Count -eq 1 -and (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($issuers[0].FullName)).Thumbprint -eq $authority.Thumbprint) "$prefix with its issuer"
        Remove-Desktop
        Assert (-not (Test-Path "Cert:\CurrentUser\My\$($state.signerThumbprint)") -and -not (Test-LabKey $state.keyName)) "$prefix what the pilot installed is removed"
    }

    # The certificate of a person, on the official basis. First with the lock closed.
    $script:Basis = 'official'
    function Get-Commitment { '' }
    foreach ($attempt in { Get-SessionCertificate }, { Start-Pilot }, { Services }) {
        Assert ((Refusal $attempt) -match 'separate authorization|not in this Windows') "refused as published: $attempt"
    }
    # Then opened for another certificate, and for this one.
    function Get-Commitment { '0' * 64 }
    function Test-Authorized { $false }
    Assert ((Refusal { Get-SessionCertificate }) -match 'not in this Windows') 'opened for one certificate, the others stay refused'
    function Test-Authorized { param($Certificate) $Certificate.Thumbprint -eq $personal.Thumbprint }
    Assert ((Get-SessionCertificate).Thumbprint -eq $personal.Thumbprint) 'the one the host accepts is found'
    $script:Hours = 2
    Assert ((Refusal { Start-Pilot }) -match 'one hour at most') 'and only for an hour'
    $script:Basis = 'synthetic'
    Save-State @{ started = 'x'; signer = (Sha $personal) }
    Assert ((Refusal { Get-SessionCertificate }) -match 'official basis only') 'a real certificate never goes to the synthetic basis'
    $imitation = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My -Subject 'CN="x, OU=SIGNPORT-SYNTHETIC, y"' -KeyAlgorithm RSA -KeyLength 2048
    Assert (-not (Test-LabMarker $imitation) -and (Test-LabMarker $authority)) 'a name that imitates the marker is not marked'
    Assert ((Refusal { Remove-LabCertificate "My/$($imitation.Thumbprint)" }) -match 'kept') 'nor removed'

    # A session with it, and the whole cleanup.
    $script:Basis = 'official'
    function Export-Chain { }                      # this one is self-signed
    function Session { Write-Utf8 $marker "pilot`n"; Save-State @{ started = 'x' }; Save-Inventory; New-Item -ItemType Directory -Force -Path "$lab/tls/issuers" | Out-Null; New-Item -ItemType Directory -Force -Path $hostBuilds[0] | Out-Null }
    Session
    function Read-Host { 'no' }
    Assert ((Refusal { Issue-Signer }) -match 'Not confirmed') 'it needs the word of the person'
    Assert (-not (Load-State).signer) 'and is not recorded without it'
    function Read-Host { 'USAR' }
    Issue-Signer
    $state = Load-State
    Assert ($state.signer -eq (Sha $personal) -and -not $state.signerThumbprint -and -not $state.keyName) 'it is recorded by fingerprint only'
    $said = @(Stop-Pilot) -join "`n"
    Assert ($said -match 'VERIFIED: every certificate that was in Windows' -and (& $there)) 'the cleanup keeps it, with its key, and says so'
    Assert (-not (Test-Path $inventory) -and -not (Test-Path $hostBuilds[0])) 'the inventory and the compiled host are gone'
    Assert ((@(Stop-Pilot) -join "`n") -match 'NOT CHECKED: the certificates that were there before') 'a second cleanup passes and does not claim to have checked'

    # A record that names it by mistake does not remove it.
    Session
    Save-State @{ started = 'x'; signer = (Sha $personal); signerThumbprint = $personal.Thumbprint }
    $null = Refusal { Stop-Pilot }
    Assert (& $there) 'a record that names it by mistake does not remove it'
    [System.IO.File]::Delete($stateFile); [System.IO.File]::Delete($inventory)

    # What a run cut off leaves, not the cut itself. The name of the key is recorded before the key is made, so three moments: only the key, the
    # certificate already in Windows and not recorded, and a record cut in the middle.
    foreach ($prefix in $LabKeyPrefix, $LabCapiPrefix) {
        foreach ($moment in 'after the key', 'after the certificate') {
            Session
            Issue-LabSigner
            $state = Load-State
            $signerEntry = "Cert:\CurrentUser\My\$($state.signerThumbprint)"
            if ($moment -eq 'after the key') { Remove-LabCertificate "My/$($state.signerThumbprint)" }
            Assert ((Test-LabKey $state.keyName) -and (Test-Path $signerEntry) -eq ($moment -eq 'after the certificate')) "$prefix cut off ${moment}: that is what is there"
            Save-State @{ started = 'x'; keyName = $state.keyName }
            $said = @(Stop-Pilot) -join "`n"
            Assert (-not (Test-Path $signerEntry) -and -not (Test-LabKey $state.keyName)) "$prefix cut off $moment, nothing synthetic is left"
            Assert ($said -match 'VERIFIED: every certificate that was in Windows' -and (& $there)) "$prefix cut off $moment, the certificate of the person stays"
        }
    }
    $prefix = $LabKeyPrefix
    Session
    Issue-LabSigner
    $state = Load-State
    Write-Utf8 $stateFile '{ "started": "x", "keyNa'
    $said = @(try { Stop-Pilot } catch { "$_" }) -join "`n"
    Assert ($said -match 'LEFT: file .*state\.json\.unreadable' -and $said -match 'Cleanup incomplete' -and (& $there)) 'a record cut in the middle is reported, never taken for a clean end'
    $found = @(Find-LabLeftovers | Where-Object { $_.KeyName -eq $state.keyName })
    Assert ($found.Count -eq 1 -and $found[0].Entry -eq "My/$($state.signerThumbprint)") 'and recovery finds what it installed'
    Remove-LabCertificate $found[0].Entry
    Remove-LabKey $state.keyName
    [System.IO.File]::Delete("$stateFile.unreadable"); if (Test-Path $inventory) { [System.IO.File]::Delete($inventory) }

    # One that disappears is reported until it is explained, however many times.
    Session
    Remove-Item "Cert:\CurrentUser\My\$($imitation.Thumbprint)" -DeleteKey
    foreach ($time in 1, 2) {
        $said = @(try { Stop-Pilot } catch { "$_" }) -join "`n"
        Assert ($said -match 'LEFT: 1 of the' -and $said -match 'Cleanup incomplete' -and $said -notmatch $imitation.Thumbprint) "a certificate that disappears is reported, time $time"
    }
    [System.IO.File]::Delete($inventory)
    Session
    [System.IO.File]::WriteAllBytes($inventory, [byte[]]@())
    $said = @(try { Stop-Pilot } catch { "$_" }) -join "`n"
    Assert ($said -match 'LEFT: .*is empty' -and $said -notmatch 'VERIFIED: every') 'an empty inventory is no proof that everything is there'
    [System.IO.File]::Delete($inventory)
    function Get-PilotBrowser { throw 'no answer' }
    Session
    $said = @(try { Stop-Pilot } catch { "$_" }) -join "`n"
    Assert ($said -match 'LEFT: browser of the pilot' -and -not (Test-Path $stateFile)) 'a browser that cannot be checked does not stop the rest of the cleanup'
    [System.IO.File]::Delete($inventory)
    Set-Item function:Get-PilotBrowser $browsers

    # Two browsers: the pilot's own profile, and another one standing for the person's.
    $browser = Find-Browser
    # Its path begins like the pilot's, and the page it opens is inside the pilot's: neither makes it the pilot's.
    $others = "$lab\browser-profile-2"
    foreach ($folder in "$lab\browser-profile", $others) {
        Start-Process -FilePath $browser -ArgumentList "--user-data-dir=`"$folder`"", '--no-first-run', '--headless=new', '--remote-debugging-port=0', "`"file:///$lab\browser-profile\x.html`""
    }
    for ($i = 0; $i -lt 40 -and -not (Test-Path "$others\DevToolsActivePort") -or -not @(Get-PilotBrowser); $i++) { if ($i -gt 60) { break }; Start-Sleep -Milliseconds 500 }
    $personalBrowser = { @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($others) }) }
    Assert (@(Get-PilotBrowser).Count -gt 0) 'the browser of the pilot is found'
    # The browser itself, not its helpers (--type=...), which start and end on their own.
    $kept = @(& $personalBrowser | Where-Object { $_.CommandLine -notmatch '\s--type=' })
    Assert ($kept.Count -eq 1) 'and so is the other one'
    Stop-PilotBrowser
    Assert (@(Get-PilotBrowser).Count -eq 0) 'the browser of the pilot is closed'
    $still = @(& $personalBrowser | Where-Object { $_.ProcessId -eq $kept[0].ProcessId -and $_.CreationDate -eq $kept[0].CreationDate })
    Assert ($still.Count -eq 1) 'the other browser is untouched'
    Stop-PilotBrowser
    & $personalBrowser | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Assert (& $there) 'the certificate of the person is there at the end'
}
finally {
    Remove-LabCertificate $authorityEntry
    Remove-Item "Cert:\CurrentUser\My\$($personal.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue
}
