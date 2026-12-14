// SPDX-License-Identifier: GPL-3.0-or-later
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
