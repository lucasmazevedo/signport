# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# CI test, on a disposable Windows runner, of the authorization of ADR-0025 with the real host: made, opened by the two lines
# a commit would have, and not moved to another certificate by anything written on the machine. The certificates are made
# here; the source is changed only in this checkout and put back. Nothing is signed.
if ($env:CI -ne 'true' -or $env:OS -ne 'Windows_NT') { throw 'For a disposable Windows CI runner only.' }
. (Join-Path $PSScriptRoot 'pilot.ps1') functions
function Assert { param([bool]$condition, [string]$what) if (-not $condition) { throw "FAILED: $what" } Write-Output "ok: $what" }
function Refusal { param([scriptblock]$of) try { $null = & $of; '' } catch { "$_" } }
function Rebuild { param([string]$commitment, [string]$until)
    $text = $source -replace 'AuthorizedCommitment => ""', "AuthorizedCommitment => `"$commitment`"" -replace 'AuthorizedUntil => ""', "AuthorizedUntil => `"$until`""
    Write-Utf8 $restrictions $text
    $script:hostPublished = $false
    Publish-Host
}
# The real host as a browser starts it, over its real pipes, with what the files on this machine say. Returns its exit code and
# the last outcome of host.log: a request with an authorization that is no authorization gets as far as the verification only
# when the session, the certificate and the installation were accepted.
$extensionId = 'a' * 32
$installation = '01936f3c-0000-7000-8000-000000000001'
$sessionFile = Join-Path $hostData 'session.json'
function Open-Session { param($Certificate, [int]$Minutes = 60, [hashtable]$Change = @{}, [datetime]$From = [datetime]::UtcNow, [int]$Seconds = 0)
    $format = "yyyy-MM-dd'T'HH:mm:ss'Z'"; $none = 'b' * 64
    $guid = [string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
    $session = [ordered]@{
        certificateSha256 = Get-Sha256 $Certificate.RawData; documentSha256 = $none; incrementSha256 = $none; attributesSha256 = $none
        instanceId = $installation; issuer = 'https://localhost'; machine = Get-Sha256 ([System.Text.Encoding]::UTF8.GetBytes($guid))
        createdAt = $From.ToString($format, [cultureinfo]::InvariantCulture)
        expiresAt = $From.AddMinutes($Minutes).AddSeconds($Seconds).ToString($format, [cultureinfo]::InvariantCulture)
    }
    foreach ($name in $Change.Keys) { $session[$name] = $Change[$name] }
    Write-Utf8 $sessionFile ($session | ConvertTo-Json -Compress)
}
function Ask { param($Certificate, [int]$After = 0)
    $payload = '{"origin":"https://localhost","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"' + (Get-Sha256 $Certificate.RawData) + '","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZQ"}'
    $message = [System.Text.Encoding]::UTF8.GetBytes('{"protocol":1,"requestId":"01936f3c-0000-7000-8000-00000000000b","action":"signHash","payload":' + $payload + '}')
    # .NET Framework would put a byte order mark before the message on a UTF-8 console.
    try { [Console]::InputEncoding = [System.Text.Encoding]::ASCII } catch { }
    $start = New-Object System.Diagnostics.ProcessStartInfo($hostExe, "chrome-extension://$extensionId/")
    $start.UseShellExecute = $false; $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $running = [System.Diagnostics.Process]::Start($start)
    $answer = $running.StandardOutput.ReadToEndAsync(); $null = $running.StandardError.ReadToEndAsync()
    Start-Sleep -Seconds $After
    # A host that refuses its session ends without reading.
    try {
        $running.StandardInput.BaseStream.Write([BitConverter]::GetBytes([int]$message.Length), 0, 4)
        $running.StandardInput.BaseStream.Write($message, 0, $message.Length)
        $running.StandardInput.Close()
    }
    catch { }
    if (-not $running.WaitForExit(60000)) { $running.Kill(); throw 'The host did not end.' }
    if ($answer.Result -match 'signatureB64') { throw 'The host signed.' }
    $last = @(Get-Content -LiteralPath (Join-Path $hostData 'host.log'))[-1]
    "$($running.ExitCode) $([regex]::Match($last, 'outcome=(\S+)').Groups[1].Value)"
}
$outside = '0 OUTSIDE_CAMPAIGN'; $noSession = '78 NO_CAMPAIGN_SESSION'
function Assert-Answer { param([string]$expected, $Certificate, [string]$what, [int]$After = 0)
    $said = Ask $Certificate $After
    Assert ($said -eq $expected) "$what ($said)"
}
# The session was accepted and the authorization of the request was the one refused.
function Assert-Reached { param($Certificate, [string]$what)
    $said = Ask $Certificate
    Assert ($said -eq '0 AUTHORIZATION_INVALID') "$what ($said)"
}
# One installation in the trust store. The host makes the store, with its access list; only its content is written here.
function Trust-Installation {
    Native $hostExe trust recover --confirm | Out-Null
    $url = { param([byte[]]$bytes) [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $key = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $point = $key.ExportParameters($false).Q; $x = & $url $point.X; $y = & $url $point.Y
    $hash = [System.Security.Cryptography.SHA256]::Create()
    $thumbprint = & $url $hash.ComputeHash([System.Text.Encoding]::ASCII.GetBytes("{`"crv`":`"P-256`",`"kty`":`"EC`",`"x`":`"$x`",`"y`":`"$y`"}"))
    $entry = "{`"instance_id`":`"$installation`",`"issuer`":`"https://localhost`",`"keys`":[{`"jwk`":{`"kty`":`"EC`",`"crv`":`"P-256`",`"x`":`"$x`",`"y`":`"$y`",`"kid`":`"test-1`",`"use`":`"sig`",`"alg`":`"ES256`"},`"thumbprint`":`"$thumbprint`",`"pin_id`":`"01936f3c-0000-7000-8000-000000000002`"}]}"
    $store = Join-Path $hostData 'trust.json'
    $text = [System.IO.File]::ReadAllText($store)
    if (-not $text.Contains('"instances":[]')) { throw 'The trust store is not the empty one.' }
    Write-Utf8 $store $text.Replace('"instances":[]', "`"instances`":[$entry]")
}
function Number { param($of) $all = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey }); 1 + [array]::IndexOf(@($all | ForEach-Object { $_.Thumbprint }), $of.Thumbprint) }

# From the lock closed, also in the commit that opens it.
$original = [System.IO.File]::ReadAllText($restrictions)
$source = $original -replace '(AuthorizedCommitment|AuthorizedUntil) => "[^"]*"', '$1 => ""'
if ($source -notmatch 'AuthorizedCommitment => ""' -or $source -notmatch 'AuthorizedUntil => ""') { throw 'The lock was not found.' }
$marked = 'CN=Sintetico de Teste, OU=SIGNPORT-SYNTHETIC'
# Validities apart: two that look the same are refused, which is asked below.
$days = 100
$personal, $another, $synthetic = 'CN=Pessoa de Teste', 'CN=Outra Pessoa de Teste', $marked | ForEach-Object {
    New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My -Subject $_ -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddDays($days); $days += 10
}
$twin = $null
$script:Basis = 'official'
try {
    Write-Utf8 $restrictions $source
    Publish-Host
    Assert (-not (Test-Authorized $personal)) 'as published, the host authorizes nobody'
    Assert ((Refusal { Get-SessionCertificate }) -match 'separate authorization') 'nor does the script'

    $script:Certificate = Number $personal; $script:ValidHours = 24
    function Read-Host { 'sim' }
    Assert ((Refusal { Authorize }) -match 'Not confirmed' -and -not (Test-Path $authorization[0])) 'without the word nothing is made'
    function Read-Host { 'AUTORIZAR' }
    $twin = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My -Subject 'CN=Gemea de Teste' -KeyAlgorithm RSA -KeyLength 2048 -NotAfter $personal.NotAfter
    $script:Certificate = Number $personal
    Assert ((Refusal { Authorize }) -match 'same issuer and the same validity' -and -not (Test-Path $authorization[0])) 'two certificates that look the same are not told apart by guessing'
    Remove-Item "Cert:\CurrentUser\My\$($twin.Thumbprint)" -DeleteKey
    $script:Certificate = Number $personal
    # With everything the person sees, not only what is returned.
    $shown = @(Authorize 6>&1 | ForEach-Object { "$_" })
    $said = @($shown | Where-Object { $_ -match '^Authorized(Commitment|Until): ' })
    Assert ($said.Count -eq 2 -and $said[0] -match '^AuthorizedCommitment: ([0-9a-f]{64})$') 'the public half is made'
    $commitment = $Matches[1]
    Assert ($said[1] -match '^AuthorizedUntil: (20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ)$') 'with its end'
    $until = $Matches[1]
    $print = Get-Sha256 $personal.RawData
    Assert ("$shown" -match 'name withheld' -and "$shown" -notmatch "$print|$($personal.Thumbprint)|$($personal.SerialNumber)|Pessoa" -and $commitment -ne $print) 'and it names nobody'
    Assert (-not @(Get-ChildItem $hostData -Filter '*.cer') -and -not (Test-Path $hostExe)) 'no copy of the certificate and no compiled host stays'
    Assert ((Refusal { Authorize }) -match 'already an authorization') 'one at a time'

    Rebuild $commitment $until
    Assert ((Get-SessionCertificate).Thumbprint -eq $personal.Thumbprint) 'a commit with the two lines opens it for that certificate'
    Assert (-not (Test-Authorized $another)) 'and for no other'
    Assert ((Refusal { Assert-Integrated }) -match 'not in main|has changes|another version') 'but not from a commit that is not in main'

    # What is on the machine is all an operator can change without a new commit.
    $kept = [System.IO.File]::ReadAllBytes($authorization[0])
    $altered = [byte[]]$kept.Clone(); $altered[$altered.Length - 20] = $altered[$altered.Length - 20] -bxor 1
    [System.IO.File]::WriteAllBytes($authorization[0], $altered)
    Assert (-not (Test-Authorized $personal)) 'an altered secret refuses'
    [System.IO.File]::Delete($authorization[0])
    Assert (-not (Test-Authorized $personal)) 'a missing one refuses'
    $moved = $hostExe; $hostExe = "$moved.none"
    Assert ((Refusal { Test-Authorized $personal }) -ne '') 'a host that does not answer is a failure, not a refusal'
    $hostExe = $moved
    $env:DOTNET_DbgEnableMiniDump = '1'
    try { Assert ((Refusal { Test-Authorized $personal }) -match 'did not answer \(78\)') 'nor does it answer where a dump could keep the secret' }
    finally { Remove-Item Env:\DOTNET_DbgEnableMiniDump }
    $null = Invoke-HostOn $another 'authorize' @('24')
    Assert ((Test-Path $authorization[0]) -and -not (Test-Authorized $another) -and -not (Test-Authorized $personal)) 'a new secret, properly made for another certificate, does not put it in the place of the first'
    [System.IO.File]::WriteAllBytes($authorization[0], $kept)
    Assert (Test-Authorized $personal) 'and the right one opens again'


    # The session, asked of the host as the browser would.
    Write-Utf8 (Join-Path $hostData 'host.json') "{`"development`":true,`"allowedExtensionIds`":[`"$extensionId`"]}"
    Trust-Installation
    Assert-Answer $noSession $synthetic 'without a session the host does not serve'
    Open-Session $synthetic 120
    Assert-Reached $synthetic 'a session of two hours with a synthetic certificate is accepted'
    Assert-Answer $outside $personal 'another certificate than the one of the session is refused'
    Open-Session $synthetic 60 @{} ([datetime]::UtcNow.AddMinutes(-61))
    Assert-Answer $noSession $synthetic 'an expired session is refused'
    Open-Session $synthetic 241
    Assert-Answer $noSession $synthetic 'so is one of more than four hours'
    Open-Session $synthetic 60 @{ extra = 'x' }
    Assert-Answer $noSession $synthetic 'one with something added'
    Open-Session $synthetic 60 @{ issuer = 'https://example.invalid' }
    Assert-Answer $noSession $synthetic 'one for another address'
    Open-Session $synthetic 60 @{ machine = 'c' * 64 }
    Assert-Answer $outside $synthetic 'one of another machine'
    Open-Session $synthetic 60 @{ instanceId = '01936f3c-0000-7000-8000-000000000009' }
    Assert-Answer $outside $synthetic 'and one for another installation'
    Open-Session $synthetic 0 @{} ([datetime]::UtcNow) 30
    Assert-Answer $outside $synthetic 'a session that ends while the host runs is over' 32

    # With the certificate that stands for a real one.
    Open-Session $personal 60
    Assert-Reached $personal 'the authorized certificate is accepted for one hour'
    Open-Session $personal 61
    Assert-Answer $outside $personal 'and not for a minute more'
    Open-Session $another 60
    Assert-Answer $outside $another 'a session changed to name another certificate is refused'
    Open-Session $personal 60
    [System.IO.File]::WriteAllBytes($authorization[0], $altered)
    Assert-Answer $outside $personal 'with an altered secret the session is refused'
    [System.IO.File]::Delete($authorization[0])
    Assert-Answer $outside $personal 'and without the secret'
    [System.IO.File]::WriteAllBytes($authorization[0], $kept)
    [System.IO.File]::WriteAllBytes($authorization[1], [byte[]]@())
    Assert-Answer $outside $personal 'and after its one use'
    Assert (-not (Test-Authorized $personal)) 'used once, it is over'
    [System.IO.File]::Delete($authorization[1])
    Assert-Reached $personal 'with the right half back it is accepted again'
    $log = Get-Content -Raw -LiteralPath (Join-Path $hostData 'host.log')
    foreach ($cert in $personal, $another, $synthetic) {
        if ($log -match "$(Get-Sha256 $cert.RawData)|$($cert.Thumbprint)|$($cert.SerialNumber)|Teste") { throw 'FAILED: the log names a certificate' }
    }
    Assert ($log.Length -gt 0) 'the log of the host names no certificate and no holder'
    Rebuild $commitment ([datetime]::UtcNow.AddHours(23).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture))
    Assert (-not (Test-Authorized $personal)) 'another end written beside the same commitment refuses'

    function Read-Host { 'CONCLUIR' }
    Assert ("$(Conclude)" -match 'VERIFIED' -and -not @($authorization | Where-Object { Test-Path $_ })) 'the end of the pilot removes the private half'
    Assert ("$(Conclude)" -match 'no authorization') 'and may be repeated'
    Rebuild $commitment $until
    Assert (-not (Test-Authorized $personal)) 'after it, not even the commit opens anything'
}
finally {
    [System.IO.File]::WriteAllText($restrictions, $original)
    Remove-Authorization
    foreach ($file in 'session.json', 'host.json', 'trust.json', 'trust.anchor', 'trust.lock') { [System.IO.File]::Delete((Join-Path $hostData $file)) }
    foreach ($cert in @($personal, $another, $synthetic, $twin | Where-Object { $_ })) { Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue }
    $hostBuilds | ForEach-Object { Remove-Folder $_ }
}
$left = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match ' de Teste' }).Count + @($authorization + $hostBuilds | Where-Object { Test-Path -LiteralPath $_ }).Count
if ($left) { throw "FAILED: $left item(s) of this test stay" }
Write-Output 'ok: nothing of this test stays'
exit 0  # the last refusal of the host was the expected one
