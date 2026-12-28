# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# D5-LAB certificate handling, apart so that CI can run it on Windows. Everything is for the current user only, and
# everything the laboratory creates carries OU=SIGNPORT-SYNTHETIC, which is how it is found again if a run is cut off.
# The organizational unit SIGNPORT-SYNTHETIC in the encoded subject. The displayed text can be imitated by a name.
function Test-LabMarker { param($Certificate)
    $text = -join ([System.Text.Encoding]::ASCII.GetBytes('SIGNPORT-SYNTHETIC') | ForEach-Object { $_.ToString('X2') })
    ([BitConverter]::ToString($Certificate.SubjectName.RawData) -replace '-', '') -match "060355040B(0C|13)12$text"
}
$LabKeyPrefix = 'signport-lab-'
# A key whose name starts like this is asked from a legacy provider of type 1, as an imported A1 often is.
$LabCapiPrefix = "${LabKeyPrefix}capi-"
$LabCapiProvider = 'Microsoft Enhanced Cryptographic Provider v1.0'

# CERT_KEY_PROV_INFO_PROP_ID: what the store records about a certificate's key. The provider and its key are not touched.
function Add-LabKeyInfo {
    if ('SignPortLab.KeyInfo' -as [type]) { return }
    Add-Type -Namespace SignPortLab -Name KeyInfo -MemberDefinition @'
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public struct Info { public string Container; public string Provider; public uint Type; public uint Flags; public uint Count; public System.IntPtr Params; public uint KeySpec; }
[System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true)]
private static extern bool CertGetCertificateContextProperty(System.IntPtr context, uint property, System.IntPtr data, ref uint size);
[System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true)]
private static extern bool CertSetCertificateContextProperty(System.IntPtr context, uint property, uint flags, ref Info data);
public static Info Read(System.IntPtr context) {
    uint size = 0;
    if (!CertGetCertificateContextProperty(context, 2, System.IntPtr.Zero, ref size)) return new Info();
    System.IntPtr data = System.Runtime.InteropServices.Marshal.AllocHGlobal((int)size);
    try {
        if (!CertGetCertificateContextProperty(context, 2, data, ref size)) return new Info();
        return (Info)System.Runtime.InteropServices.Marshal.PtrToStructure(data, typeof(Info));
    } finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(data); }
}
public static void Write(System.IntPtr context, string container, string provider, uint type) {
    Info info = new Info(); info.Container = container; info.Provider = provider; info.Type = type; info.KeySpec = 1;
    if (!CertSetCertificateContextProperty(context, 2, 0, ref info)) throw new System.ComponentModel.Win32Exception();
}
'@
}

# The key is created and proves its request through the AES provider, which shares the user's RSA containers with the
# type 1 one. The certificate then names the type 1 provider: that is what is being rehearsed.
function Open-LabCapiKey { param([string]$KeyName, [string]$Flags)
    $parameters = New-Object System.Security.Cryptography.CspParameters(24, 'Microsoft Enhanced RSA and AES Cryptographic Provider', $KeyName)
    $parameters.KeyNumber = 1
    $parameters.Flags = $Flags
    New-Object System.Security.Cryptography.RSACryptoServiceProvider(2048, $parameters)
}

function Test-LabKey { param([string]$KeyName)
    if (-not $KeyName.StartsWith($LabCapiPrefix)) { return [System.Security.Cryptography.CngKey]::Exists($KeyName) }
    # NTE_BAD_KEYSET is the one answer that means "no such key"; any other failure is not taken as absence.
    try { (Open-LabCapiKey $KeyName 'UseExistingKey').Dispose(); $true }
    catch {
        $reason = $_.Exception
        while ($reason.InnerException) { $reason = $reason.InnerException }
        if ($reason.HResult -eq 0x80090016) { $false } else { throw }
    }
}

function Open-LabStore { param([string]$Name)
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($Name, 'CurrentUser')
    $store.Open('ReadWrite'); $store
}

# Returns "Store/Thumbprint". Refuses a certificate without the marker.
function Add-LabCertificate { param([string]$Store, [string]$Path)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Path)
    if (-not (Test-LabMarker $cert)) { throw "Not a laboratory certificate: $Path" }
    $opened = Open-LabStore $Store
    try { $opened.Add($cert) } finally { $opened.Close() }   # Windows asks to confirm a Root one
    "$Store/$($cert.Thumbprint)"
}

function Remove-LabCertificate { param([string]$Entry)
    $name, $thumbprint = $Entry -split '/'
    $store = Open-LabStore $name
    try {
        foreach ($cert in @($store.Certificates | Where-Object { $_.Thumbprint -eq $thumbprint })) {
            # Whatever the record says, a certificate of the person is never removed.
            if (-not (Test-LabMarker $cert)) { throw "Not a laboratory certificate; kept: $Entry" }
            $store.Remove($cert)
        }
    }
    finally { $store.Close() }
}

# A non-exportable key in the user's key storage, and its request in PEM.
function New-LabKeyRequest { param([string]$KeyName)
    if ($KeyName.StartsWith($LabCapiPrefix)) { $rsa = Open-LabCapiKey $KeyName 'UseNonExportableKey' }
    else {
        $parameters = New-Object System.Security.Cryptography.CngKeyCreationParameters
        $parameters.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
        $parameters.Parameters.Add((New-Object System.Security.Cryptography.CngProperty('Length', [BitConverter]::GetBytes(2048), 'None')))
        $key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $KeyName, $parameters)
        $rsa = New-Object System.Security.Cryptography.RSACng($key)
    }
    $request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=lab', $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    "-----BEGIN CERTIFICATE REQUEST-----`n" + [Convert]::ToBase64String($request.CreateSigningRequest(), 'InsertLineBreaks') + "`n-----END CERTIFICATE REQUEST-----`n"
}

# Puts the issued certificate, joined to its key, into the personal store. Returns thumbprint and SHA-256.
function Install-LabSigner { param([string]$Path, [string]$KeyName)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Path)
    if (-not (Test-LabMarker $cert)) { throw "Not a laboratory certificate: $Path" }
    if ($KeyName.StartsWith($LabCapiPrefix)) {
        Add-LabKeyInfo
        [SignPortLab.KeyInfo]::Write($cert.Handle, $KeyName, $LabCapiProvider, 1)
        $withKey = $cert
    }
    else {
        $rsa = New-Object System.Security.Cryptography.RSACng([System.Security.Cryptography.CngKey]::Open($KeyName))
        $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($cert, $rsa)
    }
    $store = Open-LabStore 'My'
    try { $store.Add($withKey) } finally { $store.Close() }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    @{ thumbprint = $cert.Thumbprint; sha256 = -join ($sha.ComputeHash($cert.RawData) | ForEach-Object { $_.ToString('x2') }) }
}

function Remove-LabKey { param([string]$KeyName)
    if (-not $KeyName.StartsWith($LabKeyPrefix) -or -not (Test-LabKey $KeyName)) { return }
    if ($KeyName.StartsWith($LabCapiPrefix)) {
        $rsa = Open-LabCapiKey $KeyName 'UseExistingKey'
        $rsa.PersistKeyInCsp = $false
        $rsa.Clear()
    }
    else { [System.Security.Cryptography.CngKey]::Open($KeyName).Delete() }
}

# Every certificate carrying the marker in the three stores the laboratory writes to, with the key it was given.
function Find-LabLeftovers {
    Add-LabKeyInfo
    foreach ($name in 'Root', 'CA', 'My') {
        $store = Open-LabStore $name
        try {
            foreach ($cert in @($store.Certificates | Where-Object { Test-LabMarker $_ })) {
                $keyName = $null
                if ($cert.HasPrivateKey) { $keyName = [SignPortLab.KeyInfo]::Read($cert.Handle).Container }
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
