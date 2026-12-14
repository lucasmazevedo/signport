// SPDX-License-Identifier: GPL-3.0-or-later
// Manual experiment tool for plan P2 D3 and D7 (O-1, O-2, O-3), run by a person on their own machine with a
// certificate they are authorized to use. Never referenced by src/ and never part of the host. "chain" opens no
// key and reports counts and flags only. "sign" signs one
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

if (args is not (["provider", _] or ["chain", _] or ["sign", _] or ["sign", _, _]) || catalog.Find(args[1]) is not { } certificate)
{
    Console.WriteLine("usage: SignPort.HardwareProbe list | provider <sha256> | chain <sha256> | sign <sha256> [output directory]");
    return 64;
}

if (args[0] == "chain")
{
    DescribeChain(certificate, catalog.Chain(certificate));
    return 0;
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

// Structural facts about the chain: no name, identifier, serial number, fingerprint or certificate byte.
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
static void DescribeChain(PublicCertificate wanted, IReadOnlyList<byte[]> included)
{
    using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(wanted.Der);
    using var chain = new X509Chain();
    // The settings of the product's chain collection: nothing is downloaded and nothing is decided here.
    chain.ChainPolicy.DisableCertificateDownloads = true;
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
    chain.Build(leaf);
    X509Certificate2[] path = [.. chain.ChainElements.Select(element => element.Certificate)];
    Func<X509Certificate2, bool> selfIssued = c => c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData);
    bool ordered = path.Zip(path.Skip(1)).All(pair => pair.First.IssuerName.RawData.AsSpan().SequenceEqual(pair.Second.SubjectName.RawData));
    string[] status = [.. chain.ChainStatus.Select(s => s.Status.ToString()).Distinct().Order(StringComparer.Ordinal)];

    Console.WriteLine($"included in readCertificate: {included.Count}");
    Console.WriteLine($"intermediates found: {path.Skip(1).Count(c => !selfIssued(c))}");
    Console.WriteLine($"root found: {path.Skip(1).Any(selfIssued)}");
    Console.WriteLine($"ordered: {ordered}");
    Console.WriteLine($"duplicates: {included.Count - included.Select(Convert.ToBase64String).Distinct().Count()}");
    Console.WriteLine($"build status: {(status.Length == 0 ? "none" : string.Join(", ", status))}");
    foreach (StoreLocation location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
    {
        foreach (StoreName name in new[] { StoreName.CertificateAuthority, StoreName.Root })
        {
            using var store = new X509Store(name, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            // By name only: a certificate with the issuer's name, not proof that it issued this one.
            bool present = store.Certificates.Any(c => c.SubjectName.RawData.AsSpan().SequenceEqual(leaf.IssuerName.RawData));
            Console.WriteLine($"issuer name in {location}/{(name == StoreName.Root ? "Root" : "CA")}: {present}");
        }
    }

    foreach (X509Certificate2 element in path)
    {
        element.Dispose();
    }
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
