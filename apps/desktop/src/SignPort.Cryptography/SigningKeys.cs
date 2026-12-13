// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Contracts;

namespace SignPort.Cryptography;

public interface ISigningKeys
{
    /// <summary>
    /// Why this certificate can never be signed with here, from public data and token flags only, or null.
    /// It is asked before consent, so that no authorization is consumed for it.
    /// </summary>
    string? Refusal(string certificateSha256) => null;

    /// <summary>Opens a private key; the provider may show its own window here.</summary>
    ISigningKey Open(string certificateSha256, nint parentWindow);
}

public interface ISigningKey : IDisposable
{
    /// <summary>RSA PKCS#1 v1.5 over a SHA-256 digest that is signed as it is, never hashed again.</summary>
    byte[] SignHash(byte[] sha256Digest);
}

/// <summary>A provider failure reduced to a native error code and a number.</summary>
public sealed class KeyProviderException : Exception
{
    public KeyProviderException()
        : this(ErrorCodes.DriverUnavailable)
    {
    }

    public KeyProviderException(string code)
        : base(code) => Code = code;

    public KeyProviderException(string code, Exception inner)
        : base(code, inner) => Code = code;

    public string Code { get; }
}

/// <summary>
/// Mapping from numeric provider codes only (plan P2 §6.2). Vendors differ: it is confirmed per
/// middleware on real hardware, not by these constants.
/// </summary>
public static class ProviderErrors
{
    public static string Code(int result) => unchecked((uint)result) switch
    {
        0x8010006E or 0x80090036 or 0x800704C7 => ErrorCodes.PinCancelled, // cancelled by the user
        0x8010006C => ErrorCodes.PinBlocked,
        0x80100069 or 0x8010000C or 0x8010002E or 0x80100017 => ErrorCodes.TokenRemoved, // card or reader gone
        0x80090008 or 0x80090029 => ErrorCodes.UnsupportedAlgorithm, // NTE_BAD_ALGID, NTE_NOT_SUPPORTED
        _ => ErrorCodes.DriverUnavailable,
    };
}

/// <summary>
/// CNG and legacy CAPI keys of CurrentUser/My, through the platform. With <see cref="Pkcs11Provider"/>, the
/// only type that reaches a private key. No PIN is collected or set: the provider owns that window. Nothing is exported and nothing is
/// retried, also not with another provider.
/// </summary>
public sealed class UserStoreSigningKeys : ISigningKeys
{
    public ISigningKey Open(string certificateSha256, nint parentWindow)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2Collection certificates = store.Certificates;
        try
        {
            X509Certificate2? certificate = certificates.FirstOrDefault(
                c => c.HasPrivateKey && new PublicCertificate(c.RawData).Sha256 == certificateSha256);
            if (certificate is null)
            {
                throw new KeyProviderException(ErrorCodes.CertificateNotFound);
            }

            try
            {
                RSA key = certificate.GetRSAPrivateKey() ?? throw new KeyProviderException(ErrorCodes.UnsupportedAlgorithm);
                SetParentWindow(key, parentWindow);
                return new Key(key);
            }
            catch (CryptographicException exception)
            {
                throw new KeyProviderException(ProviderErrors.Code(exception.HResult), exception);
            }
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    /// <summary>Only the placement of the provider's PIN window depends on this.</summary>
    private static void SetParentWindow(RSA key, nint parentWindow)
    {
        if (parentWindow == 0 || !OperatingSystem.IsWindows() || key is not RSACng cng)
        {
            return;
        }

        try
        {
            // Not disposed here: the object belongs to the RSA instance that will sign.
            cng.Key.ParentWindowHandle = parentWindow;
        }
        catch (CryptographicException)
        {
            // A provider that does not take a parent places its own window.
        }
    }

    private sealed class Key(RSA key) : ISigningKey
    {
        public byte[] SignHash(byte[] sha256Digest)
        {
            try
            {
                return key.SignHash(sha256Digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            catch (CryptographicException exception)
            {
                throw new KeyProviderException(ProviderErrors.Code(exception.HResult), exception);
            }
        }

        public void Dispose() => key.Dispose();
    }
}
