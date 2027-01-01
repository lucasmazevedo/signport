# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# CI test of lab-certs.ps1 on a disposable Windows runner. It installs nothing into Root (that asks a person) and
# refuses to run anywhere else.
$ErrorActionPreference = 'Stop'
if ($env:CI -ne 'true' -or $env:OS -ne 'Windows_NT') { throw 'For a disposable Windows CI runner only.' }
. (Join-Path $PSScriptRoot 'lab-certs.ps1')

function Assert { param([bool]$condition, [string]$what) if (-not $condition) { throw "FAILED: $what" } Write-Output "ok: $what" }
function New-Authority { param([string]$subject)
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest($subject, $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($true, $false, 0, $true)))
    $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1), [DateTimeOffset]::UtcNow.AddDays(1))
}
function Save-Der { param($cert, [string]$path) [System.IO.File]::WriteAllBytes($path, $cert.RawData) }

$work = Join-Path $env:RUNNER_TEMP 'lab-certs-test'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$marked = New-Authority 'CN=Lab test authority, OU=SIGNPORT-SYNTHETIC'
Save-Der $marked "$work\authority.cer"
Save-Der (New-Authority 'CN=Not of the laboratory') "$work\other.cer"

$refused = $false
try { $null = Add-LabCertificate 'CA' "$work\other.cer" } catch { $refused = $true }
Assert $refused 'a certificate without the marker is refused'

# Standing for a certificate of the person: a record that names it by mistake must not remove it.
$personal = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2("$work\other.cer")
$opened = Open-LabStore 'My'
try { $opened.Add($personal) } finally { $opened.Close() }
$refused = $false
try { Remove-LabCertificate "My/$($personal.Thumbprint)" } catch { $refused = $true }
Assert ($refused -and (Test-Path "Cert:\CurrentUser\My\$($personal.Thumbprint)")) 'a certificate without the marker is never removed'
Remove-Item "Cert:\CurrentUser\My\$($personal.Thumbprint)"

$entry = Add-LabCertificate 'CA' "$work\authority.cer"
Add-LabKeyInfo

# One signer per kind of key: CNG, and a legacy provider of type 1.
$signers = foreach ($prefix in $LabKeyPrefix, $LabCapiPrefix) {
    $keyName = "$prefix$([guid]::NewGuid().ToString('N'))"
    Assert (-not (Test-LabKey $keyName)) "$prefix no key yet" | Out-Host
    $pem = New-LabKeyRequest $keyName
    Assert ($pem -match 'BEGIN CERTIFICATE REQUEST') "$prefix a request is written" | Out-Host
    Assert (Test-LabKey $keyName) "$prefix the key exists" | Out-Host
    if ($prefix -eq $LabCapiPrefix) {
        $rsa = Open-LabCapiKey $keyName 'UseExistingKey'
        Assert (-not $rsa.CspKeyContainerInfo.Exportable) "$prefix the key is not exportable" | Out-Host
    }
    else {
        $key = [System.Security.Cryptography.CngKey]::Open($keyName)
        Assert ($key.ExportPolicy -eq [System.Security.Cryptography.CngExportPolicies]::None) "$prefix the key is not exportable" | Out-Host
        $rsa = New-Object System.Security.Cryptography.RSACng($key)
    }
    # A leaf for that key, standing for the one lab_pki.py issues.
    $leafRequest = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Signer $keyName, OU=SIGNPORT-SYNTHETIC",
        $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $leaf = $leafRequest.Create($marked, [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1), [guid]::NewGuid().ToByteArray())
    Save-Der $leaf "$work\signer.cer"
    $signer = Install-LabSigner "$work\signer.cer" $keyName
    Assert ($signer.sha256 -match '^[0-9a-f]{64}$') "$prefix the signer is installed" | Out-Host
    $stored = Get-Item "Cert:\CurrentUser\My\$($signer.thumbprint)"
    Assert $stored.HasPrivateKey "$prefix with its key" | Out-Host
    $recorded = [SignPortLab.KeyInfo]::Read($stored.Handle)
    if ($prefix -eq $LabCapiPrefix) {
        Assert ($recorded.Type -eq 1 -and $recorded.Provider -eq $LabCapiProvider) "$prefix the store names the type 1 provider" | Out-Host
    }
    else { Assert ($recorded.Type -eq 0) "$prefix the store names a CNG provider" | Out-Host }
    # The call the Desktop makes: SHA-256, PKCS#1 v1.5, from the certificate in the store.
    $private = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($stored)
    # Not through the CSP itself, which has no SHA-256 for type 1: Windows serves the key through CNG.
    Assert ($private -is [System.Security.Cryptography.RSACng]) "$prefix the key is served through CNG" | Out-Host
    $public = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($stored)
    $digest = [byte[]](1..32)
    $signature = $private.SignHash($digest, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    Assert ($public.VerifyHash($digest, $signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) "$prefix SHA-256 is signed" | Out-Host
    $private.Dispose()
    @{ keyName = $keyName; entry = "My/$($signer.thumbprint)" }
}

# Another synthetic certificate of the same person, without a laboratory key: recovery must not offer it.
$foreign = New-Authority 'CN=Another synthetic signer, OU=SIGNPORT-SYNTHETIC'
Save-Der $foreign "$work\foreign.cer"
$foreignEntry = Add-LabCertificate 'My' "$work\foreign.cer"

$found = @(Find-LabLeftovers)
Assert (@($found | Where-Object { $_.Entry -eq $foreignEntry }).Count -eq 0) 'a certificate without a laboratory key is not offered'
Assert (@($found | Where-Object { $_.Entry -eq $entry }).Count -eq 1) 'recovery finds the authority by the marker'
foreach ($one in $signers) {
    $mine = $found | Where-Object { $_.Entry -eq $one.entry }
    Assert ($mine.KeyName -eq $one.keyName) 'recovery finds the key of the signer'
}
foreach ($item in $found) { Remove-LabCertificate $item.Entry; if ($item.KeyName) { Remove-LabKey $item.KeyName } }
Assert (@(Find-LabLeftovers).Count -eq 0) 'nothing is left'
foreach ($one in $signers) { Assert (-not (Test-LabKey $one.keyName)) 'the key is gone' }
Remove-LabCertificate $foreignEntry
Remove-Item -Recurse -Path $work
