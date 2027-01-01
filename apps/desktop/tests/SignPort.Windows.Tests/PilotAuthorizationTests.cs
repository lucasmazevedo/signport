// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.PilotHost;

namespace SignPort.Windows.Tests;

/// <summary>ADR-0025: the private half of the authorization, as Windows really keeps it.</summary>
public sealed class PilotAuthorizationTests : IDisposable
{
    private const string Machine = "5f2b6c1d9e3a47b08c6d5e4f3a2b1c0d5f2b6c1d9e3a47b08c6d5e4f3a2b1c0d";
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly DateTimeOffset Until = Now.AddHours(24);

    private readonly string directory = Directory.CreateTempSubdirectory("signport-authorization-").FullName;
    private readonly X509Certificate2 certificate = Made();
    private readonly X509Certificate2 another = Made();

    private string SecretFile => Path.Combine(directory, "authorization.dat");

    public void Dispose()
    {
        certificate.Dispose();
        another.Dispose();
        Directory.Delete(directory, recursive: true);
    }

    private static X509Certificate2 Made()
    {
        using var key = RSA.Create(2048);
        return new CertificateRequest("CN=Pessoa de Teste", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private (PilotAuthorizationFiles Files, PilotAuthorization Authorization) Authorized()
    {
        var files = new PilotAuthorizationFiles(directory);
        string commitment = files.Create(certificate, Machine, Until);
        return (files, new PilotAuthorization(
            commitment, Until.UtcDateTime.ToString(PilotAuthorization.Format, System.Globalization.CultureInfo.InvariantCulture), files));
    }

    [Fact]
    public void The_secret_is_kept_under_DPAPI_and_opens_for_its_certificate_only()
    {
        (PilotAuthorizationFiles files, PilotAuthorization authorization) = Authorized();
        byte[] secret = files.Secret()!;
        Assert.Equal(PilotAuthorization.SecretBytes, secret.Length);
        Assert.True(File.ReadAllBytes(SecretFile).AsSpan().IndexOf(secret) < 0);
        Assert.Throws<CryptographicException>(
            () => ProtectedData.Unprotect(File.ReadAllBytes(SecretFile), null, DataProtectionScope.CurrentUser));
        Assert.True(authorization.Covers(certificate, Machine, Now));
        Assert.False(authorization.Covers(another, Machine, Now));
    }

    [Fact]
    public void A_secret_altered_cut_replaced_or_gone_refuses()
    {
        (PilotAuthorizationFiles files, PilotAuthorization authorization) = Authorized();
        byte[] kept = File.ReadAllBytes(SecretFile);
        byte[] altered = [.. kept];
        altered[^20] ^= 1;
        foreach (byte[] content in (byte[][])[altered, kept[..(kept.Length / 2)], [], new byte[8192]])
        {
            File.WriteAllBytes(SecretFile, content);
            Assert.False(authorization.Covers(certificate, Machine, Now));
        }

        // Another authorization, properly made here for another certificate, is not the one of the commit.
        File.Delete(SecretFile);
        files.Create(another, Machine, Until);
        Assert.False(authorization.Covers(another, Machine, Now));
        Assert.False(authorization.Covers(certificate, Machine, Now));
        File.Delete(SecretFile);
        Assert.False(authorization.Covers(certificate, Machine, Now));

        File.WriteAllBytes(SecretFile, kept);
        Assert.True(authorization.Covers(certificate, Machine, Now));
    }

    [Fact]
    public void It_is_never_written_over_and_is_used_once()
    {
        (PilotAuthorizationFiles files, PilotAuthorization authorization) = Authorized();
        Assert.Throws<IOException>(() => files.Create(certificate, Machine, Until));
        Assert.True(authorization.Spend());
        // The mark is on disk, so another process finds it too.
        Assert.False(new PilotAuthorizationFiles(directory).Spend());
        Assert.False(authorization.Covers(certificate, Machine, Now));
    }
}
