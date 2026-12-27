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

$entry = Add-LabCertificate 'CA' "$work\authority.cer"
$keyName = "$LabKeyPrefix$([guid]::NewGuid().ToString('N'))"
$pem = New-LabKeyRequest $keyName
Assert ($pem -match 'BEGIN CERTIFICATE REQUEST') 'a request is written'
$key = [System.Security.Cryptography.CngKey]::Open($keyName)
Assert ($key.ExportPolicy -eq [System.Security.Cryptography.CngExportPolicies]::None) 'the key is not exportable'

# A leaf for that key, standing for the one lab_pki.py issues.
$leafRequest = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=Signer, OU=SIGNPORT-SYNTHETIC',
    (New-Object System.Security.Cryptography.RSACng($key)), [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$leaf = $leafRequest.Create($marked, [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1), [byte[]](1, 2, 3, 4))
Save-Der $leaf "$work\signer.cer"
$signer = Install-LabSigner "$work\signer.cer" $keyName
Assert ($signer.sha256 -match '^[0-9a-f]{64}$') 'the signer is installed'
Assert ((Get-Item "Cert:\CurrentUser\My\$($signer.thumbprint)").HasPrivateKey) 'with its key'

# Another synthetic certificate of the same person, without a laboratory key: recovery must not offer it.
$foreign = New-Authority 'CN=Another synthetic signer, OU=SIGNPORT-SYNTHETIC'
Save-Der $foreign "$work\foreign.cer"
$foreignEntry = Add-LabCertificate 'My' "$work\foreign.cer"

$found = @(Find-LabLeftovers)
Assert (@($found | Where-Object { $_.Entry -eq $foreignEntry }).Count -eq 0) 'a certificate without a laboratory key is not offered'
Assert (@($found | Where-Object { $_.Entry -eq $entry }).Count -eq 1) 'recovery finds the authority by the marker'
$mine = $found | Where-Object { $_.Entry -eq "My/$($signer.thumbprint)" }
Assert ($mine.KeyName -eq $keyName) 'recovery finds the key of the signer'
foreach ($item in $found) { Remove-LabCertificate $item.Entry; if ($item.KeyName) { Remove-LabKey $item.KeyName } }
Assert (@(Find-LabLeftovers).Count -eq 0) 'nothing is left'
Assert (-not [System.Security.Cryptography.CngKey]::Exists($keyName)) 'the key is gone'
Remove-LabCertificate $foreignEntry
Remove-Item -Recurse -Path $work
