// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class VerifierTests
{
    private const string Certificate = "0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c";
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string InstanceB = "01936f3c-0000-7000-8000-0000000000bb";

    [Theory]
    [InlineData("authorization-jws.vectors.json", 22)]
    [InlineData("authorization-jws-strict.vectors.json", 34)]
    public void Agrees_with_every_protocol_vector(string file, int count)
    {
        var cases = Vectors.Cases(file).ToList();

        Assert.Equal(count, cases.Count);
        foreach (var vector in cases)
        {
            Verification result = AuthorizationVerifier.Verify(vector.Command, vector.Trust, vector.Now, vector.Policy);

            Assert.True((result.Code ?? "valid") == vector.Expect, $"{vector.Name}: {result.Code} {result.Detail}");
            Assert.True(vector.Detail is null || vector.Detail == result.Detail, $"{vector.Name}: {result.Detail}");
        }
    }

    [Theory]
    [InlineData(-31, "AUTHORIZATION_EXPIRED")]
    [InlineData(-30, null)]
    [InlineData(149, null)]
    [InlineData(150, "AUTHORIZATION_EXPIRED")]
    public void The_time_window_has_a_bounded_skew(int secondsFromNotBefore, string? expected)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        long notBefore = (long)claims["nbf"]!;
        Assert.Equal(notBefore + 120, (long)claims["exp"]!);

        Verification result = Verify(hub.Command(claims), hub.Trust, notBefore + secondsFromNotBefore);

        Assert.Equal(expected, result.Code);
    }

    [Theory]
    [InlineData(300, null)]
    [InlineData(301, "AUTHORIZATION_INVALID")]
    public void The_lifetime_is_bounded_by_the_host(int lifetime, string? expected)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        claims["exp"] = (long)claims["iat"]! + lifetime;

        Assert.Equal(expected, Verify(hub.Command(claims), hub.Trust).Code);
    }

    [Theory]
    [InlineData("nbf")]
    [InlineData("iat")]
    public void A_start_after_the_expiry_is_invalid(string claim)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        claims[claim] = (long)claims["exp"]! + 1;

        Assert.Equal("lifetime", Verify(hub.Command(claims), hub.Trust).Detail);
    }

    [Fact]
    public void The_verifying_record_decides_the_issuer_identity_and_consume_endpoint()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        var trust = new TrustSnapshot([a.Record, b.Record]);

        Verification result = Verify(b.Command(b.Claims(Certificate)), trust);

        Assert.Null(result.Code);
        Assert.Equal(b.InstanceId, result.Instance!.InstanceId);
        Assert.Equal(b.Issuer + "/api/v1/local/authorizations/consume", result.Instance.ConsumeEndpoint.AbsoluteUri);
    }

    /// <summary>A's key over B's claims: B being trusted gives A's signature no authority.</summary>
    [Theory]
    [InlineData("iss")]
    [InlineData("instance_id")]
    [InlineData("both")]
    public void One_instance_cannot_speak_for_another(string borrowed)
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        JsonNode claims = a.Claims(Certificate);
        if (borrowed is "iss" or "both")
        {
            claims["iss"] = b.Issuer;
        }

        if (borrowed is "instance_id" or "both")
        {
            claims["instance_id"] = b.InstanceId;
        }

        Verification result = Verify(a.Command(claims), new TrustSnapshot([a.Record, b.Record]));

        Assert.Equal("INSTANCE_UNTRUSTED", result.Code);
        Assert.Equal("issuer/instance", result.Detail);
    }

    [Fact]
    public void The_origin_of_the_authorization_is_the_trusted_issuer_and_nothing_else()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        using var other = new Installation("b", "kid-b", InstanceB);
        JsonNode claims = hub.Claims(Certificate);

        Assert.Null(Verify(hub.Command(claims), hub.Trust).Code);
        foreach (string origin in new[] { other.Issuer, "https://app.elsewhere.example.invalid", "https://sub." + hub.Issuer["https://".Length..], hub.Issuer + ":8443" })
        {
            // The key is trusted, the sender reports the same origin and the manifest agrees: still not the issuer's origin.
            JsonNode forged = hub.Claims(Certificate);
            forged["origin"] = origin;
            forged["consent"]!["instance"]!["origin"] = origin;
            Installation.Rehash(forged);

            Verification result = Verify(hub.Command(forged), new TrustSnapshot([hub.Record, other.Record]));

            Assert.Equal("ORIGIN_DENIED", result.Code);
            Assert.Equal("origin issuer", result.Detail);
        }
    }

    [Fact]
    public void A_sender_that_reports_another_origin_keeps_the_existing_origin_refusal()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        SignHashCommand command = hub.Command(claims) with { Origin = "https://other.example.invalid" };

        Verification result = Verify(command, hub.Trust);

        Assert.Equal("ORIGIN_DENIED", result.Code);
        Assert.Equal("origin", result.Detail);
    }

    [Fact]
    public void A_key_id_held_by_two_instances_is_refused_and_no_key_is_tried()
    {
        using var a = new Installation("a", "shared", InstanceA);
        using var b = new Installation("b", "shared", InstanceB);
        foreach (TrustSnapshot trust in (TrustSnapshot[])[new([a.Record, b.Record]), new([b.Record, a.Record])])
        {
            Verification result = Verify(a.Command(a.Claims(Certificate)), trust);

            Assert.Equal("INSTANCE_UNTRUSTED", result.Code);
            Assert.Equal("ambiguous kid", result.Detail);
        }
    }

    /// <summary>The signature of B's key under A's key id: the other record is never consulted.</summary>
    [Fact]
    public void A_mismatch_never_falls_back_to_another_record()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        JsonNode claims = b.Claims(Certificate);

        Verification result = Verify(b.Command(claims, b.Sign(claims, "kid-a")), new TrustSnapshot([a.Record, b.Record]));

        Assert.Equal("AUTHORIZATION_INVALID", result.Code);
        Assert.Equal("signature", result.Detail);
    }

    [Fact]
    public void A_removed_instance_is_untrusted()
    {
        using var a = new Installation("a", "kid-a", InstanceA);

        Assert.Equal("INSTANCE_UNTRUSTED", Verify(a.Command(a.Claims(Certificate)), TrustSnapshot.Empty).Code);
    }

    [Theory]
    [InlineData("attempt_id")]
    [InlineData("signed_attributes_digest_b64")]
    [InlineData("certificate_sha256")]
    [InlineData("digest_algorithm")]
    [InlineData("signature_algorithm")]
    public void Every_command_field_is_bound(string claim)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        SignHashCommand command = hub.Command(claims);
        command = claim switch
        {
            "attempt_id" => command with { AttemptId = "01936f3c-0000-7000-8000-0000000000ff" },
            "signed_attributes_digest_b64" => command with { SignedAttributesDigestB64 = "JNdMGc/tNt+VOGJKyWKnwGKpAmgmVX/PU8T65xkBEjA=" },
            "certificate_sha256" => command with { CertificateSha256 = new string('a', 64) },
            "digest_algorithm" => command with { DigestAlgorithm = "SHA-1" },
            _ => command with { SignatureAlgorithm = "RSA_PSS" },
        };

        Assert.Equal("command binding", Verify(command, hub.Trust).Detail);
    }

    [Theory]
    [InlineData("instance", "instance_id", InstanceB)]
    [InlineData("instance", "origin", "https://b.example.invalid")]
    [InlineData("document", "document_sha256", null)]
    [InlineData("certificate", "certificate_sha256", null)]
    [InlineData(null, "purpose", "Outra finalidade")]
    public void The_manifest_must_agree_with_the_claims(string? section, string member, string? value)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        (section is null ? claims["consent"]! : claims["consent"]![section]!)[member] = value ?? new string('b', 64);
        Installation.Rehash(claims);

        Assert.Equal("consent consistency", Verify(hub.Command(claims), hub.Trust).Detail);
    }

    [Theory]
    [InlineData(SignPort.Security.Es256.SignatureBytes - 1)]
    [InlineData(SignPort.Security.Es256.SignatureBytes + 1)]
    public void Only_a_64_byte_signature_is_accepted(int length)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        string[] segments = hub.Sign(claims).Split('.');
        string jws = $"{segments[0]}.{segments[1]}.{System.Buffers.Text.Base64Url.EncodeToString(new byte[length])}";

        Assert.Equal("signature encoding", Verify(hub.Command(claims, jws), hub.Trust).Detail);
    }

    [Fact]
    public void A_key_that_is_not_on_the_curve_is_never_used()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.Claims(Certificate);
        PublicJwk broken = hub.Jwk with { Y = hub.Jwk.X };
        var trust = new TrustSnapshot([hub.Record with { Keys = [broken] }]);

        Assert.Equal("trusted key profile", Verify(hub.Command(claims), trust).Detail);
    }

    private static Verification Verify(SignHashCommand command, TrustSnapshot trust, long now = Vectors.Now) =>
        AuthorizationVerifier.Verify(command, trust, now, VerificationPolicy.Default);
}
