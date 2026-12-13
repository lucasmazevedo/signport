// SPDX-License-Identifier: GPL-3.0-or-later
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Net.Pkcs11Interop.Common;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.TestHost;

namespace SignPort.Core.Tests;

/// <summary>Plan P2 D5 without a module: DigestInfo, error codes and what may be loaded.</summary>
public sealed class Pkcs11RuleTests
{
    /// <summary>The known signature decrypts to exactly the DigestInfo the provider hands to CKM_RSA_PKCS.</summary>
    [Fact]
    public void DigestInfo_is_what_the_known_answer_signature_covers()
    {
        using var vector = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(
            TestData.RepositoryRoot, "packages", "protocol", "fixtures", "v1", "crypto", "rsa-signhash.vector.json")));
        string Field(string name) => vector.RootElement.GetProperty(name).GetString()!;
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(Field("public_key_spki_der_b64")), out _);
        RSAParameters key = rsa.ExportParameters(false);
        static BigInteger Number(byte[] bytes) => new(bytes, isUnsigned: true, isBigEndian: true);

        byte[] encoded = BigInteger.ModPow(
            Number(Convert.FromBase64String(Field("signature_b64"))), Number(key.Exponent!), Number(key.Modulus!))
            .ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] digestInfo = Pkcs11Provider.DigestInfo(Convert.FromBase64String(Field("digest_b64")));

        Assert.Equal(51, digestInfo.Length);
        Assert.Equal(digestInfo, encoded[^51..]);
        Assert.Equal(0, encoded[^52]);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(51)]
    public void DigestInfo_takes_only_a_SHA_256_digest(int length) => Assert.Equal(
        ErrorCodes.UnsupportedAlgorithm, Assert.Throws<KeyProviderException>(() => Pkcs11Provider.DigestInfo(new byte[length])).Code);

    [Theory]
    [InlineData(CKR.CKR_CANCEL, ErrorCodes.PinCancelled)]
    [InlineData(CKR.CKR_FUNCTION_CANCELED, ErrorCodes.PinCancelled)]
    [InlineData(CKR.CKR_PIN_LOCKED, ErrorCodes.PinBlocked)]
    [InlineData(CKR.CKR_DEVICE_REMOVED, ErrorCodes.TokenRemoved)]
    [InlineData(CKR.CKR_TOKEN_NOT_PRESENT, ErrorCodes.TokenRemoved)]
    [InlineData(CKR.CKR_SESSION_HANDLE_INVALID, ErrorCodes.TokenRemoved)]
    [InlineData(CKR.CKR_MECHANISM_INVALID, ErrorCodes.UnsupportedAlgorithm)]
    [InlineData(CKR.CKR_KEY_TYPE_INCONSISTENT, ErrorCodes.UnsupportedAlgorithm)]
    [InlineData(CKR.CKR_PIN_INCORRECT, ErrorCodes.DriverUnavailable)]
    [InlineData(CKR.CKR_GENERAL_ERROR, ErrorCodes.DriverUnavailable)]
    public void Module_errors_map_from_their_number(CKR result, string code) => Assert.Equal(code, Pkcs11Provider.Code(result));

    [Fact]
    public void The_product_lists_no_module()
    {
        Assert.Empty(Pkcs11Modules.Verified);
        Assert.All(Pkcs11Modules.Verified, module => Assert.False(module.SessionAuthenticatedByCaller));
    }

    [Fact]
    public void Only_native_libraries_in_system_directories_are_loadable()
    {
        string system = OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.System)
            : "/usr/lib";
        string library = OperatingSystem.IsWindows() ? Path.Combine(system, "kernel32.dll") : SystemLibrary();
        string text = OperatingSystem.IsWindows() ? Path.Combine(system, "drivers", "etc", "hosts") : "/usr/lib/os-release";
        // A directory that only its owner writes, so that the location alone refuses the copy (/tmp would not do).
        string outside = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "signport-module-" + Guid.NewGuid().ToString("N"));
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(outside);
        }
        else
        {
            Directory.CreateDirectory(outside, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            for (var directory = new DirectoryInfo(outside); directory is not null; directory = directory.Parent)
            {
                Assert.Equal(default, directory.UnixFileMode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite));
            }
        }

        string copy = Path.Combine(outside, "module");
        File.Copy(library, copy);
        try
        {
            Assert.True(Pkcs11Modules.IsLoadable(library));
            Assert.False(Pkcs11Modules.IsLoadable(copy));
            Assert.False(Pkcs11Modules.IsLoadable(Path.GetFileName(library)));
            Assert.False(Pkcs11Modules.IsLoadable(Path.Combine(system, "..", Path.GetFileName(system), Path.GetFileName(library))));
            Assert.False(Pkcs11Modules.IsLoadable(Path.Combine(system, "signport-absent")));
            Assert.False(Pkcs11Modules.IsLoadable(text));
            if (!OperatingSystem.IsWindows())
            {
                Assert.False(Pkcs11Modules.IsLoadable(LinkedSystemLibrary()));
            }
        }
        finally
        {
            Directory.Delete(outside, recursive: true);
        }
    }

    [Fact]
    public void Only_administrators_can_replace_a_loadable_Windows_module()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows access control");
            return;
        }

        string own = Path.GetTempFileName();
        try
        {
            Assert.True(Pkcs11Modules.OnlyAdministratorsCanReplace(Path.Combine(Environment.SystemDirectory, "kernel32.dll")));
            Assert.False(Pkcs11Modules.OnlyAdministratorsCanReplace(own));
        }
        finally
        {
            File.Delete(own);
        }
    }

    [Fact]
    public void A_module_without_a_verified_token_is_never_loaded()
    {
        using var provider = new Pkcs11Provider([new Pkcs11Module(Path.Combine(Path.GetTempPath(), "absent"), [])]);

        Assert.Empty(provider.WithPrivateKey());
        Assert.Equal(ErrorCodes.CertificateNotFound, provider.Refusal(new string('0', 64)));
    }

    /// <summary>A library that is no PKCS#11 module is loaded once: asking again does not run it again.</summary>
    [Fact]
    public void A_module_that_failed_to_load_is_not_loaded_again()
    {
        string library = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.SystemDirectory, "version.dll")
            : SystemLibrary();
        using var provider = new Pkcs11Provider([new Pkcs11Module(library, [new Pkcs11TokenModel("Any", "Token")])]);
        string sha256 = new('0', 64);

        KeyProviderException first = Assert.Throws<KeyProviderException>(() => provider.Open(sha256, 0));
        KeyProviderException second = Assert.Throws<KeyProviderException>(() => provider.Open(sha256, 0));

        Assert.Equal((ErrorCodes.DriverUnavailable, ErrorCodes.DriverUnavailable), (first.Code, second.Code));
        Assert.NotNull(first.InnerException);
        Assert.Null(second.InnerException);
    }

    private static string LinkedSystemLibrary() => Directory
        .EnumerateFiles("/usr/lib/x86_64-linux-gnu", "*.so.*")
        .First(path => new FileInfo(path).LinkTarget is not null);

    private static string SystemLibrary() => Directory
        .EnumerateFiles($"/usr/lib/{System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture switch { System.Runtime.InteropServices.Architecture.Arm64 => "aarch64", _ => "x86_64" }}-linux-gnu", "libc.so.6")
        .First();
}

/// <summary>Plan P2 D5 against SoftHSM. Synthetic keys; it is no evidence about any real token.</summary>
public sealed class SoftHsmTests(SoftHsmToken token) : IClassFixture<SoftHsmToken>
{
    private static readonly byte[] Digest = SHA256.HashData("SignPort synthetic digest"u8);

    private bool Available()
    {
        if (token.Module is null)
        {
            Assert.NotEqual("1", Environment.GetEnvironmentVariable("SIGNPORT_REQUIRE_SOFTHSM"));
            Assert.Skip("SoftHSM is not installed");
        }

        return true;
    }

    private Pkcs11Provider Provider(bool authenticatedByCaller = true, params Pkcs11TokenModel[] models) =>
        new([new Pkcs11Module(token.Module!, models.Length > 0 ? models : [SoftHsmToken.Model], authenticatedByCaller)]);

    [Fact]
    public void Lists_end_entity_certificates_and_their_chain_without_a_login()
    {
        Assert.True(Available());
        using Pkcs11Provider provider = Provider();

        var listed = provider.WithPrivateKey().Select(c => c.Sha256).ToList();

        Assert.Contains(token.Leaf.Sha256, listed);
        Assert.DoesNotContain(new PublicCertificate(token.Authority).Sha256, listed);
        Assert.Equal(token.Authority, Assert.Single(provider.Chain(token.Leaf)));
    }

    [Fact]
    public void Signs_the_digest_as_it_is()
    {
        Assert.True(Available());
        using IDisposable owner = token.Login();
        using Pkcs11Provider provider = Provider();
        Assert.Null(provider.Refusal(token.Leaf.Sha256));

        byte[] signature;
        using (ISigningKey key = provider.Open(token.Leaf.Sha256, 0))
        {
            signature = key.SignHash((byte[])Digest.Clone());
        }

        // PKCS#1 v1.5 is deterministic: an independent implementation with the same key gives the same bytes.
        Assert.Equal(token.Key.SignHash(Digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), signature);
    }

    [Fact]
    public void A_token_without_a_protected_authentication_path_is_refused_before_any_login()
    {
        Assert.True(Available());
        using Pkcs11Provider provider = Provider(authenticatedByCaller: false);

        Assert.Equal(ErrorCodes.DriverUnavailable, provider.Refusal(token.Leaf.Sha256));
        Assert.Equal(ErrorCodes.DriverUnavailable, Assert.Throws<KeyProviderException>(() => provider.Open(token.Leaf.Sha256, 0)).Code);
        Assert.False(token.LoggedIn(provider));
    }

    [Fact]
    public void Without_the_callers_login_nothing_is_signed()
    {
        Assert.True(Available());
        using Pkcs11Provider provider = Provider();
        using ISigningKey key = provider.Open(token.Leaf.Sha256, 0);

        Assert.Equal(ErrorCodes.DriverUnavailable, Assert.Throws<KeyProviderException>(() => key.SignHash((byte[])Digest.Clone())).Code);
    }

    [Fact]
    public void Another_token_model_is_not_used()
    {
        Assert.True(Available());
        using Pkcs11Provider provider = Provider(true, new Pkcs11TokenModel("Another", "Token"));

        Assert.Empty(provider.WithPrivateKey());
        Assert.Equal(ErrorCodes.CertificateNotFound, provider.Refusal(token.Leaf.Sha256));
    }

    [Theory]
    [InlineData(SoftHsmToken.NoKey, ErrorCodes.DriverUnavailable, false)]
    [InlineData(SoftHsmToken.NoSign, ErrorCodes.UnsupportedAlgorithm, false)]
    [InlineData(SoftHsmToken.OtherMechanism, ErrorCodes.UnsupportedAlgorithm, true)]
    [InlineData(SoftHsmToken.LoginPerUse, ErrorCodes.DriverUnavailable, false)]
    public void Unusable_keys_fail_with_their_code(string which, string code, bool refusedByTheModule)
    {
        Assert.True(Available());
        using IDisposable owner = token.Login();
        using Pkcs11Provider provider = Provider();
        using ISigningKey key = provider.Open(token.Certificate(which).Sha256, 0);

        KeyProviderException refused = Assert.Throws<KeyProviderException>(() => key.SignHash((byte[])Digest.Clone()));

        Assert.Equal(code, refused.Code);

        // A provider check must refuse by itself, before the module is asked to sign.
        Assert.Equal(refusedByTheModule, refused.InnerException is not null);
    }

    [Fact]
    public void A_certificate_that_left_the_token_after_opening_is_not_signed_with()
    {
        Assert.True(Available());
        using IDisposable owner = token.Login();
        using Pkcs11Provider provider = Provider();
        PublicCertificate removable = SoftHsmToken.AddRemovable(owner, out Action remove);
        using ISigningKey key = provider.Open(removable.Sha256, 0);

        remove();

        Assert.Equal(ErrorCodes.TokenRemoved, Assert.Throws<KeyProviderException>(() => key.SignHash((byte[])Digest.Clone())).Code);
    }

    [Fact]
    public void An_absent_certificate_is_not_found()
    {
        Assert.True(Available());
        using Pkcs11Provider provider = Provider();

        Assert.Equal(ErrorCodes.CertificateNotFound, provider.Refusal(new string('0', 64)));
    }
}
