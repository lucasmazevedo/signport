// SPDX-License-Identifier: GPL-3.0-or-later
// Manual experiment tool for plan P2 D3 (O-1, O-2, O-3), run by a person on their own machine with a
// certificate they are authorized to use. Never referenced by src/ and never part of the host. It signs one
// fixed synthetic digest, prints no name and no identifier, and keeps nothing.
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Cryptography;

if (!OperatingSystem.IsWindows())
{
    Console.WriteLine("Windows only.");
    return 64;
}

var catalog = new CertificateCatalog(new UserCertificateStore(), TimeProvider.System);
if (args is ["list"])
{
    foreach (CertificateSummary summary in catalog.List(includeExpired: true))
    {
        Console.WriteLine($"{summary.Sha256} {summary.KeyAlgorithm} {summary.KeySizeBits} {summary.Eligibility}");
    }

    return 0;
}

if (args is not ["sign", var fingerprint] || catalog.Find(fingerprint) is not { } certificate)
{
    Console.WriteLine("usage: SignPort.HardwareProbe list | sign <certificate-sha256>");
    return 64;
}

byte[] digest = SHA256.HashData("SignPort hardware experiment - not a document"u8);
var clock = Stopwatch.StartNew();
try
{
    using ISigningKey key = new UserStoreSigningKeys().Open(fingerprint, parentWindow: 0);
    Console.WriteLine($"open: {clock.ElapsedMilliseconds} ms");
    clock.Restart();
    byte[] signature = key.SignHash(digest);
    Console.WriteLine($"signhash: {clock.ElapsedMilliseconds} ms");
    using X509Certificate2 parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
    using RSA publicKey = parsed.GetRSAPublicKey()!;
    bool verified = publicKey.VerifyHash(digest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    Console.WriteLine($"verified: {verified}");
    return verified ? 0 : 1;
}
catch (KeyProviderException exception)
{
    Console.WriteLine($"{exception.Code} 0x{exception.InnerException?.HResult ?? 0:X8} after {clock.ElapsedMilliseconds} ms");
    return 1;
}
