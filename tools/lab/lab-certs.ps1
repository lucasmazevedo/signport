# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# D5-LAB certificate handling, apart so that CI can run it on Windows. Everything is for the current user only, and
# everything the laboratory creates carries OU=SIGNPORT-SYNTHETIC, which is how it is found again if a run is cut off.
$LabMarker = '(^|, )OU=SIGNPORT-SYNTHETIC(,|$)'
$LabKeyPrefix = 'signport-lab-'

function Open-LabStore { param([string]$Name)
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($Name, 'CurrentUser')
    $store.Open('ReadWrite'); $store
}

# Returns "Store/Thumbprint". Refuses a certificate without the marker.
function Add-LabCertificate { param([string]$Store, [string]$Path)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Path)
    if ($cert.Subject -notmatch $LabMarker) { throw "Not a laboratory certificate: $Path" }
    $opened = Open-LabStore $Store
    try { $opened.Add($cert) } finally { $opened.Close() }   # Windows asks to confirm a Root one
    "$Store/$($cert.Thumbprint)"
}

function Remove-LabCertificate { param([string]$Entry)
    $name, $thumbprint = $Entry -split '/'
    $store = Open-LabStore $name
    try { $store.Certificates | Where-Object { $_.Thumbprint -eq $thumbprint } | ForEach-Object { $store.Remove($_) } }
    finally { $store.Close() }
}

# A non-exportable key in the user's key storage, and its request in PEM.
function New-LabKeyRequest { param([string]$KeyName)
    $parameters = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $parameters.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
    $parameters.Parameters.Add((New-Object System.Security.Cryptography.CngProperty('Length', [BitConverter]::GetBytes(2048), 'None')))
    $key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $KeyName, $parameters)
    $rsa = New-Object System.Security.Cryptography.RSACng($key)
    $request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=lab', $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    "-----BEGIN CERTIFICATE REQUEST-----`n" + [Convert]::ToBase64String($request.CreateSigningRequest(), 'InsertLineBreaks') + "`n-----END CERTIFICATE REQUEST-----`n"
}

# Puts the issued certificate, joined to its key, into the personal store. Returns thumbprint and SHA-256.
function Install-LabSigner { param([string]$Path, [string]$KeyName)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Path)
    $rsa = New-Object System.Security.Cryptography.RSACng([System.Security.Cryptography.CngKey]::Open($KeyName))
    $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($cert, $rsa)
    $store = Open-LabStore 'My'
    try { $store.Add($withKey) } finally { $store.Close() }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    @{ thumbprint = $cert.Thumbprint; sha256 = -join ($sha.ComputeHash($cert.RawData) | ForEach-Object { $_.ToString('x2') }) }
}

function Remove-LabKey { param([string]$KeyName)
    if ($KeyName.StartsWith($LabKeyPrefix) -and [System.Security.Cryptography.CngKey]::Exists($KeyName)) {
        [System.Security.Cryptography.CngKey]::Open($KeyName).Delete()
    }
}

# Every certificate carrying the marker in the three stores the laboratory writes to, with the key it was given.
function Find-LabLeftovers {
    foreach ($name in 'Root', 'CA', 'My') {
        $store = Open-LabStore $name
        try {
            foreach ($cert in @($store.Certificates | Where-Object { $_.Subject -match $LabMarker })) {
                $keyName = $null
                if ($cert.HasPrivateKey) {
                    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
                    if ($rsa -is [System.Security.Cryptography.RSACng]) { $keyName = $rsa.Key.KeyName }
                }
                # Other synthetic test hierarchies carry the marker too: in Root only a laboratory TLS authority,
                # and in My only a certificate whose key the laboratory created.
                if ($name -eq 'Root' -and $cert.Subject -notmatch 'LAB TLS ROOT ') { continue }
                if ($name -eq 'My' -and $keyName -notlike "$LabKeyPrefix*") { continue }
                New-Object PSObject -Property @{ Entry = "$name/$($cert.Thumbprint)"; Subject = $cert.Subject; KeyName = $keyName }
            }
        }
        finally { $store.Close() }
    }
}
