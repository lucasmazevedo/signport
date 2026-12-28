// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Cryptography;

namespace SignPort.Windows.Tests;

/// <summary>
/// Synthetic certificates with persisted, non-exportable software keys in CurrentUser/My, removed on
/// disposal. They are no evidence about tokens, smart cards or vendor middleware.
/// </summary>
internal sealed class SyntheticKey : IDisposable
{
    private readonly X509Certificate2 certificate;
    private readonly Action deleteKey;
    private bool keyDeleted;

    private SyntheticKey(X509Certificate2 certificate, Action deleteKey)
    {
        this.certificate = certificate;
        this.deleteKey = deleteKey;
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(certificate);
        Sha256 = new PublicCertificate(certificate.RawData).Sha256;
    }

    public string Sha256 { get; }

    public byte[] Der => certificate.RawData;

    public static void RequireUserStore()
    {
        if (Environment.GetEnvironmentVariable("SIGNPORT_ALLOW_REGISTRATION") != "1")
        {
            Assert.False(Environment.GetEnvironmentVariable("CI") == "true", "SIGNPORT_ALLOW_REGISTRATION is required in CI.");
            Assert.Skip("Set SIGNPORT_ALLOW_REGISTRATION=1 to add synthetic certificates to the current user store.");
        }
    }

    /// <param name="certify">The certificate for the new key; self-signed by default.</param>
    public static SyntheticKey Cng(Func<RSA, X509Certificate2>? certify = null)
    {
        string name = $"signport-test-{Guid.NewGuid():N}";
        var parameters = new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        using CngKey key = CngKey.Create(CngAlgorithm.Rsa, name, parameters);
        using var rsa = new RSACng(key);
        return new SyntheticKey((certify ?? SelfSigned)(rsa), () => CngKey.Open(name).Delete());
    }

    /// <summary>A legacy CSP key (PROV_RSA_AES).</summary>
    public static SyntheticKey Capi()
    {
        var parameters = new CspParameters(24)
        {
            KeyContainerName = $"signport-test-{Guid.NewGuid():N}",
            Flags = CspProviderFlags.UseNonExportableKey,
        };
        using var rsa = new RSACryptoServiceProvider(2048, parameters) { PersistKeyInCsp = true };
        return new SyntheticKey(SelfSigned(rsa), () =>
        {
            using var existing = new RSACryptoServiceProvider(new CspParameters(24)
            {
                KeyContainerName = parameters.KeyContainerName,
                Flags = CspProviderFlags.UseExistingKey,
            })
            { PersistKeyInCsp = false };
        });
    }

    /// <summary>
    /// What an imported A1 often is: the certificate names "Microsoft Enhanced Cryptographic Provider v1.0", of
    /// type 1 (PROV_RSA_FULL), whose own CryptoAPI has no SHA-256. The key is in the user's RSA containers, which
    /// the Microsoft providers share, and only the certificate's record says which provider to ask.
    /// </summary>
    public static SyntheticKey CapiType1()
    {
        string container = $"signport-test-{Guid.NewGuid():N}";
        CspParameters Parameters(CspProviderFlags flags) => new(24, null, container)
        {
            KeyNumber = (int)KeyNumber.Exchange,
            Flags = flags,
        };
        using var rsa = new RSACryptoServiceProvider(2048, Parameters(CspProviderFlags.UseNonExportableKey)) { PersistKeyInCsp = true };
        using X509Certificate2 signed = SelfSigned(rsa);
        X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(signed.RawData);
        ProviderRecord.Set(certificate, container, ProviderRecord.Enhanced, type: 1);
        return new SyntheticKey(certificate, () =>
        {
            using var existing = new RSACryptoServiceProvider(Parameters(CspProviderFlags.UseExistingKey)) { PersistKeyInCsp = false };
        });
    }

    public static SyntheticKey Of(string provider) => provider switch
    {
        "cng" => Cng(),
        "capi" => Capi(),
        "capi-type-1" => CapiType1(),
        _ => throw new ArgumentOutOfRangeException(nameof(provider)),
    };

    /// <summary>What the store says of the key's provider, read from the store and not from this object.</summary>
    public (uint Type, string Provider) StoredProvider()
    {
        (uint type, string provider, _) = ProviderRecord.Get(FromStore());
        return (type, provider);
    }

    /// <summary>The key as the product asks for it, for tests that look at what came back.</summary>
    public RSA OpenFromStore() => FromStore().GetRSAPrivateKey()!;

    /// <summary>The key through CryptoAPI and the recorded provider, which the platform tries only when CNG does not answer.</summary>
    public RSACryptoServiceProvider OpenRecordedCsp()
    {
        (uint type, string provider, string container) = ProviderRecord.Get(FromStore());
        return new RSACryptoServiceProvider(new CspParameters((int)type, provider, container)
        {
            KeyNumber = (int)KeyNumber.Exchange,
            Flags = CspProviderFlags.UseExistingKey,
        });
    }

    private X509Certificate2 FromStore()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        return store.Certificates.Single(c => c.RawData.AsSpan().SequenceEqual(certificate.RawData));
    }

    /// <summary>The certificate stays in the store while its key is gone, as with an absent device.</summary>
    public void DeleteKey()
    {
        keyDeleted = true;
        deleteKey();
    }

    public bool Verifies(byte[] digest, byte[] signature)
    {
        using RSA publicKey = certificate.GetRSAPublicKey()!;
        return publicKey.VerifyHash(digest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    public void Dispose()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Remove(certificate);
        certificate.Dispose();
        if (!keyDeleted)
        {
            deleteKey();
        }
    }

    private static X509Certificate2 SelfSigned(RSA key)
    {
        var request = new CertificateRequest(
            "CN=SIGNPORT SINTETICO:00000000000", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }
}

/// <summary>CERT_KEY_PROV_INFO_PROP_ID of a certificate: which provider Windows asks for its key.</summary>
internal static class ProviderRecord
{
    public const string Enhanced = "Microsoft Enhanced Cryptographic Provider v1.0";
    private const uint KeyProviderInfo = 2;

    public static void Set(X509Certificate2 certificate, string container, string provider, uint type)
    {
        nint containerName = Marshal.StringToHGlobalUni(container);
        nint providerName = Marshal.StringToHGlobalUni(provider);
        try
        {
            var info = new Info { Container = containerName, Provider = providerName, Type = type, KeySpec = (uint)KeyNumber.Exchange };
            if (!CertSetCertificateContextProperty(certificate.Handle, KeyProviderInfo, 0, in info))
            {
                throw new CryptographicException(Marshal.GetLastPInvokeError());
            }
        }
        finally
        {
            Marshal.FreeHGlobal(containerName);
            Marshal.FreeHGlobal(providerName);
        }
    }

    public static (uint Type, string Provider, string Container) Get(X509Certificate2 certificate)
    {
        uint size = 0;
        if (!CertGetCertificateContextProperty(certificate.Handle, KeyProviderInfo, 0, ref size))
        {
            throw new CryptographicException(Marshal.GetLastPInvokeError());
        }

        nint data = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!CertGetCertificateContextProperty(certificate.Handle, KeyProviderInfo, data, ref size))
            {
                throw new CryptographicException(Marshal.GetLastPInvokeError());
            }

            Info info = Marshal.PtrToStructure<Info>(data);
            return (info.Type, Marshal.PtrToStringUni(info.Provider)!, Marshal.PtrToStringUni(info.Container)!);
        }
        finally
        {
            Marshal.FreeHGlobal(data);
        }
    }

#pragma warning disable SYSLIB1054 // The generated marshalling needs unsafe code, which this project does not allow.
    [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertSetCertificateContextProperty(nint context, uint property, uint flags, in Info data);

    [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertGetCertificateContextProperty(nint context, uint property, nint data, ref uint size);
#pragma warning restore SYSLIB1054

    [StructLayout(LayoutKind.Sequential)]
    private struct Info
    {
        public nint Container;
        public nint Provider;
        public uint Type;
        public uint Flags;
        public uint ParameterCount;
        public nint Parameters;
        public uint KeySpec;
    }
}
