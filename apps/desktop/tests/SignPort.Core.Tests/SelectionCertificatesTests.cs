// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Cryptography;

namespace SignPort.Core.Tests;

/// <summary>
/// What a selection may offer and release: eligible certificates from public data, the display label, and the intermediates
/// without any self-issued certificate. Synthetic certificates only; no key is read from any store.
/// </summary>
public sealed class SelectionCertificatesTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(Vectors.Now);

    [Theory]
    [InlineData("TITULAR SINTETICO DE TESTE:12345678901", "e-CPF ***.***.789-**")]
    [InlineData("EMPRESA SINTETICA LTDA:12345678000195", "e-CNPJ **.***.***/****-**")]
    [InlineData("TITULAR SEM NUMERO", "Certificado digital")]
    [InlineData("TITULAR:1234567890", "Certificado digital")]
    [InlineData("TITULAR:123456789012", "Certificado digital")]
    [InlineData("TITULAR:12345678901 EXTRA", "Certificado digital")]
    [InlineData("", "Certificado digital")]
    public void The_label_is_the_kind_and_at_most_three_digits_and_never_the_name(string commonName, string expected)
    {
        string label = SelectionLabel.From(commonName);

        Assert.Equal(expected, label);
        Assert.DoesNotContain("TITULAR", label, StringComparison.Ordinal);
        Assert.DoesNotContain("EMPRESA", label, StringComparison.Ordinal);
        Assert.True(label.Count(char.IsAsciiDigit) <= 3, label);
        Assert.True(label.Length <= 64);
    }

    [Fact]
    public void The_label_of_a_certificate_comes_from_its_common_name_only()
    {
        PublicCertificate certificate = Issue("CN=TITULAR SINTETICO:12345678901, SERIALNUMBER=99999999999", Rsa(2048), -1, 30);

        Assert.Equal("e-CPF ***.***.789-**", SelectionLabel.For(certificate.Der));
        Assert.Equal("Certificado digital", SelectionLabel.For([0x30, 0x00]));
    }

    [Fact]
    public void The_chain_keeps_issuers_drops_a_self_issued_root_and_stops_at_ten()
    {
        byte[] root = Issue("CN=RAIZ SINTETICA", Rsa(2048), -30, 300).Der;
        byte[] intermediate = IssuedBy("CN=INTERMEDIARIA SINTETICA", "CN=RAIZ SINTETICA");
        byte[] crossed = IssuedBy("CN=RAIZ CRUZADA", "CN=OUTRA RAIZ");

        IReadOnlyList<byte[]> kept = SelectionChain.Intermediates([intermediate, crossed, root]);

        Assert.Equal(2, kept.Count);
        Assert.Contains(kept, c => c.SequenceEqual(intermediate));
        Assert.Contains(kept, c => c.SequenceEqual(crossed));
        Assert.DoesNotContain(kept, c => c.SequenceEqual(root));
        Assert.Equal(SelectionChain.MaxIntermediates, SelectionChain.Intermediates([.. Enumerable.Repeat(intermediate, 25)]).Count);
        Assert.Empty(SelectionChain.Intermediates([[0x30, 0x00], [1, 2, 3]]));
    }

    [Fact]
    public void The_provider_offers_only_eligible_certificates_with_their_public_data_and_opens_no_key()
    {
        var store = new Store(
            Issue("CN=BOM:12345678901", Rsa(2048), -1, 30),
            Issue("CN=expirado", Rsa(2048), -30, -1),
            Issue("CN=fraco", Rsa(1024), -1, 30),
            Issue("CN=eliptico", Elliptic(), -1, 30));
        var provider = new CatalogSelectionProvider(store, new Clock(Now));

        IReadOnlyList<SelectableCertificate> offered = provider.Eligible();

        SelectableCertificate only = Assert.Single(offered);
        Assert.Equal("RSA", only.KeyAlgorithm);
        Assert.Equal("BOM:***", only.Holder);
        Assert.Equal("e-CPF ***.***.789-**", only.DocumentLabel);
        Assert.Equal(store.Stored[0].Sha256, only.Sha256);
        Assert.True(only.Der.SequenceEqual(store.Stored[0].Der));
        Assert.Equal(nameof(SelectableCertificate), only.ToString());
        Assert.True(store.PrivateKeyListings >= 1);
    }

    private static RSA Rsa(int bits) => RSA.Create(bits);

    private static ECDsa Elliptic() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private static PublicCertificate Issue(string subject, AsymmetricAlgorithm key, int fromDays, int toDays)
    {
        CertificateRequest request = key is RSA rsa
            ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = request.CreateSelfSigned(Now.AddDays(fromDays), Now.AddDays(toDays));
        return new PublicCertificate(certificate.RawData);
    }

    /// <summary>A certificate whose subject and issuer differ: signed by another (synthetic) authority.</summary>
    private static byte[] IssuedBy(string subject, string issuer)
    {
        using RSA authorityKey = Rsa(2048);
        using RSA key = Rsa(2048);
        var authority = new CertificateRequest(issuer, authorityKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 root = authority.CreateSelfSigned(Now.AddDays(-30), Now.AddDays(300));
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 issued = request.Create(root, Now.AddDays(-1), Now.AddDays(30), RandomNumberGenerator.GetBytes(8));
        return issued.RawData;
    }

    private sealed class Store(params PublicCertificate[] certificates) : ICertificateStore
    {
        public IReadOnlyList<PublicCertificate> Stored => certificates;

        public int PrivateKeyListings { get; private set; }

        public IReadOnlyList<PublicCertificate> WithPrivateKey()
        {
            PrivateKeyListings++;
            return certificates;
        }

        public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => [];
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
