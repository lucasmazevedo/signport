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
    public void A_self_signed_root_is_recognized_by_its_own_signature_for_RSA_and_ECDSA()
    {
        byte[] rsaRoot = Issue("CN=RAIZ RSA", Rsa(2048), -30, 300).Der;
        byte[] ecdsaRoot = Issue("CN=RAIZ EC", Elliptic(), -30, 300).Der;

        Assert.Equal(RootKind.SelfSigned, SelfSignedRoot.Classify(rsaRoot));
        Assert.Equal(RootKind.SelfSigned, SelfSignedRoot.Classify(ecdsaRoot));
        Assert.Empty(SelectionChain.Intermediates([rsaRoot, ecdsaRoot]));
    }

    [Fact]
    public void A_certificate_with_the_same_name_signed_by_another_key_is_a_cross_certificate_and_is_kept()
    {
        byte[] rollover = SameNameOtherKey("CN=RAIZ COM CHAVE NOVA");

        Assert.Equal(RootKind.Other, SelfSignedRoot.Classify(rollover));
        Assert.Equal(rollover, Assert.Single(SelectionChain.Intermediates([rollover])));
    }

    [Fact]
    public void A_certificate_with_equal_names_and_a_broken_signature_is_not_reported_as_a_root()
    {
        byte[] root = Issue("CN=RAIZ ADULTERADA", Rsa(2048), -30, 300).Der;
        byte[] broken = [.. root];
        broken[^1] ^= 0xFF;

        Assert.Equal(RootKind.SelfSigned, SelfSignedRoot.Classify(root));
        Assert.Equal(RootKind.Other, SelfSignedRoot.Classify(broken));
        Assert.Single(SelectionChain.Intermediates([broken]));
    }

    [Fact]
    public void A_self_named_certificate_with_an_unverified_algorithm_makes_the_chain_indeterminate_and_an_unreadable_one_is_never_offered()
    {
        using RSA key = Rsa(2048);
        var request = new CertificateRequest("CN=RAIZ PSS", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        using X509Certificate2 pss = request.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(30));

        // Equal names and an algorithm that is not verified here: it may be a root, so it is not released and the chain is not determinate.
        Assert.Equal(RootKind.Undetermined, SelfSignedRoot.Classify(pss.RawData));
        Assert.Empty(SelectionChain.Intermediates([pss.RawData]));
        Assert.False(SelectionChain.Determinate([pss.RawData]));
        // A chain of verifiable roots, a rollover and a broken-signature certificate is determinate: only an indeterminate root refuses a leaf.
        byte[] intermediate = IssuedBy("CN=INTERMEDIARIA", "CN=AUTORIDADE");
        byte[] rsaRoot = Issue("CN=RAIZ RSA D", Rsa(2048), -30, 300).Der;
        byte[] ecdsaRoot = Issue("CN=RAIZ EC D", Elliptic(), -30, 300).Der;
        byte[] rollover = SameNameOtherKey("CN=RAIZ DETERMINADA");
        byte[] broken = [.. rsaRoot];
        broken[^1] ^= 0xFF;
        Assert.True(SelectionChain.Determinate([intermediate, rsaRoot, ecdsaRoot, rollover, broken]));
        Assert.False(SelectionChain.Determinate([intermediate, rsaRoot, pss.RawData]));
        Assert.True(SelectionChain.Determinate([NotACertificate, [0x30, 0x00], []]));
        Assert.Equal(RootKind.Unreadable, SelfSignedRoot.Classify(NotACertificate));
        Assert.Empty(SelectionChain.Intermediates([NotACertificate, [0x30, 0x00], []]));
    }

    [Fact]
    public void An_elliptic_cross_certificate_with_the_same_name_is_kept_and_a_broken_elliptic_root_is_not_reported_as_a_root()
    {
        byte[] rollover = SameNameOtherEllipticKey("CN=RAIZ EC COM CHAVE NOVA");
        byte[] root = Issue("CN=RAIZ EC ADULTERADA", Elliptic(), -30, 300).Der;
        byte[] broken = [.. root];
        broken[^1] ^= 0xFF;

        Assert.Equal(RootKind.Other, SelfSignedRoot.Classify(rollover));
        Assert.Equal(RootKind.SelfSigned, SelfSignedRoot.Classify(root));
        Assert.Equal(RootKind.Other, SelfSignedRoot.Classify(broken));
        Assert.Equal(2, SelectionChain.Intermediates([rollover, broken, root]).Count);
    }

    [Fact]
    public void An_intermediate_over_the_size_limit_is_dropped_and_one_at_the_limit_is_kept()
    {
        byte[] small = IssuedBy("CN=PEQUENA", "CN=AUTORIDADE");
        byte[] large = IssuedBy("CN=GRANDE", "CN=AUTORIDADE", SelectionLimits.MaxDerBytes);
        Assert.True(large.Length > SelectionLimits.MaxDerBytes);

        IReadOnlyList<byte[]> kept = SelectionChain.Intermediates([large, small]);

        byte[] atLimit = IssuedByOfSize(SelectionLimits.MaxDerBytes);
        byte[] oneOver = IssuedByOfSize(SelectionLimits.MaxDerBytes + 1);

        Assert.Equal(small, Assert.Single(kept));
        Assert.Equal(12288, SelectionLimits.MaxDerBytes);
        Assert.Equal(SelectionLimits.MaxDerBytes, atLimit.Length);
        Assert.Equal(SelectionLimits.MaxDerBytes + 1, oneOver.Length);
        Assert.Equal(atLimit, Assert.Single(SelectionChain.Intermediates([oneOver, atLimit])));
    }

    [Fact]
    public void The_provider_never_offers_a_certificate_that_would_break_the_result_schema_and_names_the_issuer()
    {
        PublicCertificate normal = Issue("CN=NORMAL:12345678901", Rsa(2048), -1, 30);
        using RSA key = Rsa(2048);
        var request = new CertificateRequest("CN=GRANDE", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509Extension(new Oid("1.2.3.4.5"), new byte[SelectionLimits.MaxDerBytes], false));
        using X509Certificate2 big = request.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(30));
        var provider = new CatalogSelectionProvider(new Store(normal, new PublicCertificate(big.RawData)), new Clock(Now));

        SelectableCertificate only = Assert.Single(provider.Eligible());

        Assert.Equal(normal.Sha256, only.Sha256);
        Assert.Equal(only.Holder, only.Issuer);
        Assert.True(big.RawData.Length > SelectionLimits.MaxDerBytes);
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

    [Fact]
    public void The_provider_drops_the_roots_it_proves_and_marks_a_chain_with_a_root_it_cannot_identify()
    {
        PublicCertificate leaf = Issue("CN=TITULAR:12345678901", Rsa(2048), -1, 30);
        byte[] intermediate = IssuedBy("CN=INTERMEDIARIA P", "CN=AUTORIDADE P");
        byte[] rsaRoot = Issue("CN=RAIZ P", Rsa(2048), -30, 300).Der;
        using RSA pssKey = Rsa(2048);
        var request = new CertificateRequest("CN=RAIZ PSS P", pssKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        using X509Certificate2 pssRoot = request.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(30));

        SelectableCertificate proven = Assert.Single(new CatalogSelectionProvider(new Store(leaf) { Issuers = [intermediate, rsaRoot] }, new Clock(Now)).Eligible());
        SelectableCertificate unproven = Assert.Single(new CatalogSelectionProvider(new Store(leaf) { Issuers = [intermediate, pssRoot.RawData] }, new Clock(Now)).Eligible());

        Assert.True(proven.ChainDeterminate);
        Assert.Equal(intermediate, Assert.Single(proven.Intermediates));
        Assert.False(unproven.ChainDeterminate);
        Assert.Equal(intermediate, Assert.Single(unproven.Intermediates));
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
    private static byte[] IssuedBy(string subject, string issuer, int padding = 0)
    {
        using RSA authorityKey = Rsa(2048);
        using RSA key = Rsa(2048);
        var authority = new CertificateRequest(issuer, authorityKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 root = authority.CreateSelfSigned(Now.AddDays(-30), Now.AddDays(300));
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (padding > 0)
        {
            request.CertificateExtensions.Add(new X509Extension(new Oid("1.2.3.4.5"), new byte[padding], false));
        }

        using X509Certificate2 issued = request.Create(root, Now.AddDays(-1), Now.AddDays(30), Serial());
        return issued.RawData;
    }

    // Random, and always eight bytes in DER: a leading zero or a set high bit would change the length of the
    // certificate from one issuance to the next, and IssuedByOfSize needs the length to depend on the padding alone.
    private static byte[] Serial()
    {
        byte[] serial = RandomNumberGenerator.GetBytes(8);
        serial[0] = (byte)((serial[0] & 0x3F) | 0x40);
        return serial;
    }

    private static readonly byte[] NotACertificate = [0x30, 0x03, 0x02, 0x01, 0x05];

    /// <summary>An intermediate of exactly this many DER bytes: the padding extension is adjusted until the encoding has that length.</summary>
    private static byte[] IssuedByOfSize(int length)
    {
        int padding = length - 1400;
        for (int attempt = 0; attempt < 8; attempt++)
        {
            byte[] der = IssuedBy("CN=MEDIDA", "CN=AUTORIDADE", padding);
            if (der.Length == length)
            {
                return der;
            }

            padding += length - der.Length;
        }

        throw new InvalidOperationException("The size could not be reached.");
    }

    /// <summary>An elliptic certificate whose subject and issuer names are equal but which another key signed.</summary>
    private static byte[] SameNameOtherEllipticKey(string name)
    {
        using ECDsa oldKey = Elliptic();
        using ECDsa newKey = Elliptic();
        var authority = new CertificateRequest(name, oldKey, HashAlgorithmName.SHA256);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 old = authority.CreateSelfSigned(Now.AddDays(-30), Now.AddDays(300));
        var request = new CertificateRequest(name, newKey, HashAlgorithmName.SHA256);
        using X509Certificate2 crossed = request.Create(old, Now.AddDays(-1), Now.AddDays(30), RandomNumberGenerator.GetBytes(8));
        return crossed.RawData;
    }

    /// <summary>A certificate whose subject and issuer names are equal but which another key signed (a key rollover).</summary>
    private static byte[] SameNameOtherKey(string name)
    {
        using RSA oldKey = Rsa(2048);
        using RSA newKey = Rsa(2048);
        var authority = new CertificateRequest(name, oldKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 old = authority.CreateSelfSigned(Now.AddDays(-30), Now.AddDays(300));
        var request = new CertificateRequest(name, newKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 crossed = request.Create(old, Now.AddDays(-1), Now.AddDays(30), RandomNumberGenerator.GetBytes(8));
        return crossed.RawData;
    }

    private sealed class Store(params PublicCertificate[] certificates) : ICertificateStore
    {
        public PublicCertificate[] Stored => certificates;

        public int PrivateKeyListings { get; private set; }

        public IReadOnlyList<PublicCertificate> WithPrivateKey()
        {
            PrivateKeyListings++;
            return certificates;
        }

        public IReadOnlyList<byte[]> Issuers { get; init; } = [];

        public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => Issuers;
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
