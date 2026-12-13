// SPDX-License-Identifier: GPL-3.0-or-later
// Manual experiment tool for plan P2 D3 and D7 (O-1, O-2, O-3), run by a person on their own machine with a
// certificate they are authorized to use. Never referenced by src/ and never part of the host. It signs one
// fixed synthetic digest and prints no name and no identifier. It never exports a private key; with a
// directory argument it writes public material only, for an independent check.
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Core;
using SignPort.Cryptography;

// A provider may keep key material in this process, so it gets the protections of the host.
CrashReporting.Harden();
if (!OperatingSystem.IsWindows())
{
    Console.WriteLine("Windows only.");
    return 64;
}

if (CrashReporting.RuntimeDumpConfigured())
{
    Console.WriteLine("A runtime crash dump is configured in this environment; remove it first.");
    return 78;
}

// The record names the holder, so it never goes into a repository.
if (args is [_, _, var target])
{
    for (DirectoryInfo? ancestor = new(Path.GetFullPath(target)); ancestor is not null; ancestor = ancestor.Parent)
    {
        if (Path.Exists(Path.Combine(ancestor.FullName, ".git")))
        {
            Console.WriteLine("The output directory must be outside any repository.");
            return 64;
        }
    }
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

if (args is not (["provider", _] or ["sign", _] or ["sign", _, _]) || catalog.Find(args[1]) is not { } certificate)
{
    Console.WriteLine("usage: SignPort.HardwareProbe list | provider <sha256> | sign <sha256> [output directory]");
    return 64;
}

string fingerprint = args[1];
byte[] digest = SHA256.HashData("SignPort hardware experiment - not a document"u8);
var clock = Stopwatch.StartNew();
try
{
    if (args[0] == "provider")
    {
        // Opens the key, which may show the provider's window, and reads its description only.
        Console.WriteLine(ProviderOf(certificate));
        return 0;
    }

    using ISigningKey key = new UserStoreSigningKeys().Open(fingerprint, parentWindow: 0);
    Console.WriteLine($"open: {clock.ElapsedMilliseconds} ms");
    clock.Restart();
    byte[] signature = key.SignHash((byte[])digest.Clone());
    Console.WriteLine($"signhash: {clock.ElapsedMilliseconds} ms");
    using X509Certificate2 parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
    using RSA publicKey = parsed.GetRSAPublicKey()!;
    bool verified = publicKey.VerifyHash(digest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    Console.WriteLine($"verified: {verified}");
    if (args is [_, _, var directory])
    {
        Directory.CreateDirectory(directory);
        File.WriteAllBytes(Path.Combine(directory, "certificate.der"), certificate.Der);
        File.WriteAllText(Path.Combine(directory, "public-key.pem"), publicKey.ExportSubjectPublicKeyInfoPem());
        File.WriteAllBytes(Path.Combine(directory, "digest.bin"), digest);
        File.WriteAllBytes(Path.Combine(directory, "signature.bin"), signature);
    }

    return verified ? 0 : 1;
}
catch (KeyProviderException exception)
{
    Console.WriteLine($"{exception.Code} 0x{exception.InnerException?.HResult ?? 0:X8} after {clock.ElapsedMilliseconds} ms");
    return 1;
}
catch (CryptographicException exception)
{
    Console.WriteLine($"{ProviderErrors.Code(exception.HResult)} 0x{exception.HResult:X8} after {clock.ElapsedMilliseconds} ms");
    return 1;
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
static string ProviderOf(PublicCertificate wanted)
{
    using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
    using X509Certificate2 certificate = store.Certificates.First(c => c.HasPrivateKey && c.RawData.AsSpan().SequenceEqual(wanted.Der));
    using RSA? key = certificate.GetRSAPrivateKey();
    return key switch
    {
        RSACng cng => $"CNG provider: {cng.Key.Provider?.Provider}; export policy: {cng.Key.ExportPolicy}; size: {cng.KeySize}",
        RSACryptoServiceProvider csp =>
            $"CAPI provider: {csp.CspKeyContainerInfo.ProviderName}; exportable: {csp.CspKeyContainerInfo.Exportable}; size: {csp.KeySize}",
        null => "no RSA private key",
        _ => key.GetType().Name,
    };
}
