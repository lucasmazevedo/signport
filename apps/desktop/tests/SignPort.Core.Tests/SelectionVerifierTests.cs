// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>
/// The Desktop verifier of the Hub's selection authorization (ADR-0022, stage 2). Synthetic keys and claims only. A successful
/// verification proves that the Hub authorized this request for this origin and instance: nothing more, and nothing is released.
/// </summary>
public sealed class SelectionVerifierTests
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string InstanceB = "01936f3c-0000-7000-8000-0000000000bb";
    private const string Certificate = "0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c";

    private static SelectionVerification Verify(Installation hub, JsonNode claims, string? origin = null, TrustSnapshot? trust = null, long now = Vectors.Now, SelectionVerificationPolicy? policy = null, string? token = null) =>
        SelectionAuthorizationVerifier.Verify(origin ?? hub.Issuer, token ?? hub.SignSelection(claims), trust ?? hub.Trust, now, policy ?? SelectionVerificationPolicy.Default);

    [Fact]
    public void A_valid_selection_authorization_is_accepted_and_bound_to_the_pin_of_its_key()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);

        SelectionVerification result = Verify(hub, hub.SelectionClaims());

        Assert.True(result.Succeeded, result.Detail);
        Assert.Equal(hub.Issuer, result.Claims!.Origin);
        Assert.Equal("select-signing-certificate", SelectionSchemas.Purpose);
        Assert.True(result.Binding!.IsComplete);
        Assert.Equal(hub.InstanceId, result.Instance!.InstanceId);
    }

    [Fact]
    public void A_signing_authorization_is_not_a_selection_authorization()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode signing = hub.Claims(Certificate);

        SelectionVerification result = Verify(hub, signing, token: hub.Sign(signing));

        Assert.Equal("AUTHORIZATION_INVALID", result.Code);
        Assert.Equal("header schema", result.Detail);
    }

    [Fact]
    public void A_selection_authorization_is_not_accepted_as_a_signing_authorization()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode signing = hub.Claims(Certificate);
        string selection = hub.SignSelection(hub.SelectionClaims());

        Verification result = AuthorizationVerifier.Verify(hub.Command(signing, selection), hub.Trust, Vectors.Now, VerificationPolicy.Default);

        Assert.Equal("AUTHORIZATION_INVALID", result.Code);
        Assert.Equal("header schema", result.Detail);
    }

    [Fact]
    public void Selection_claims_signed_under_the_signing_type_are_refused()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();

        Assert.Equal("header schema", Verify(hub, claims, token: hub.SignSelection(claims, typ: "signport-local-authz+jwt")).Detail);
        Assert.Equal("header schema", Verify(hub, claims, token: hub.SignSelection(claims, typ: "JWT")).Detail);
    }

    [Theory]
    [InlineData("certificate_sha256")]
    [InlineData("attempt_id")]
    [InlineData("preparation_id")]
    [InlineData("tenant_id")]
    [InlineData("user_id")]
    [InlineData("signed_attributes_digest_b64")]
    [InlineData("fingerprint")]
    public void Claims_that_belong_to_a_signing_authorization_or_name_a_certificate_are_refused(string member)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        claims[member] = "01936f3c-0000-7000-8000-000000000004";

        Assert.Equal("claims schema", Verify(hub, claims).Detail);
    }

    [Theory]
    [InlineData("iss")]
    [InlineData("aud")]
    [InlineData("iat")]
    [InlineData("nbf")]
    [InlineData("exp")]
    [InlineData("jti")]
    [InlineData("instance_id")]
    [InlineData("transaction_id")]
    [InlineData("document")]
    [InlineData("origin")]
    [InlineData("purpose")]
    [InlineData("disclosure")]
    [InlineData("key_policy")]
    [InlineData("consent")]
    public void Every_claim_is_required(string member)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        ((JsonObject)claims).Remove(member);

        Assert.Equal("AUTHORIZATION_INVALID", Verify(hub, claims).Code);
    }

    [Theory]
    [InlineData("purpose", "identify")]
    [InlineData("purpose", "sign")]
    [InlineData("disclosure", "fingerprint")]
    [InlineData("disclosure", "inventory")]
    [InlineData("aud", "org.signport.hub")]
    public void The_constants_of_the_profile_are_exact(string member, string value)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        claims[member] = value;

        Assert.Equal("claims schema", Verify(hub, claims).Detail);
    }

    [Fact]
    public void An_unknown_key_a_foreign_key_and_an_altered_token_are_refused()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        using var other = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();

        Assert.Equal("unknown kid", Verify(hub, claims, token: hub.SignSelection(claims, kid: "kid-unknown")).Detail);
        Assert.Equal("signature", Verify(hub, claims, token: other.SignSelection(claims)).Detail);
        string token = hub.SignSelection(claims);
        string altered = token[..^2] + (token[^2] == 'A' ? 'B' : 'A') + token[^1];
        Assert.Equal("AUTHORIZATION_INVALID", Verify(hub, claims, token: altered).Code);
    }

    [Fact]
    public void A_key_pinned_by_two_records_is_ambiguous_and_refused()
    {
        using var a = new Installation("a", "kid-shared", InstanceA);
        using var b = new Installation("b", "kid-shared", InstanceB);
        TrustSnapshot both = new TrustSnapshot([a.Record, b.Record]).Identified();

        Assert.Equal("ambiguous kid", Verify(a, a.SelectionClaims(), trust: both).Detail);
    }

    [Fact]
    public void A_store_without_pin_identity_releases_nothing()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        TrustSnapshot legacy = new TrustSnapshot([hub.Record with { PinIds = new Dictionary<string, string>() }]) { Legacy = true };
        TrustSnapshot memory = new([hub.Record with { PinIds = new Dictionary<string, string>() }]);

        Assert.Equal("INSTANCE_UNTRUSTED", Verify(hub, hub.SelectionClaims(), trust: legacy).Code);
        Assert.Equal("INSTANCE_UNTRUSTED", Verify(hub, hub.SelectionClaims(), trust: memory).Code);
        Assert.Equal("INSTANCE_UNTRUSTED", Verify(hub, hub.SelectionClaims(), trust: TrustSnapshot.Empty.Identified()).Code);
        // Pins and a store id intact, but flagged as a format 1 store: only the early guard refuses it.
        TrustSnapshot flagged = new TrustSnapshot([hub.Record]) { Legacy = true, StoreId = hub.Trust.StoreId, Generation = 1 };
        Assert.Equal("INSTANCE_UNTRUSTED", Verify(hub, hub.SelectionClaims(), trust: flagged).Code);
        Assert.Equal("trust identity", Verify(hub, hub.SelectionClaims(), trust: flagged).Detail);
    }

    [Fact]
    public void The_issuer_and_the_instance_must_be_those_of_the_record_that_verified_the_key()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode otherIssuer = hub.SelectionClaims();
        otherIssuer["iss"] = "https://elsewhere.example.invalid";
        otherIssuer["origin"] = "https://elsewhere.example.invalid";
        JsonNode otherInstance = hub.SelectionClaims();
        otherInstance["instance_id"] = InstanceB;

        Assert.Equal("issuer/instance", Verify(hub, otherIssuer, origin: "https://elsewhere.example.invalid").Detail);
        Assert.Equal("issuer/instance", Verify(hub, otherInstance).Detail);
    }

    [Theory]
    [InlineData(180, null)]
    [InlineData(181, "AUTHORIZATION_INVALID")]
    public void The_lifetime_is_at_most_180_seconds(int lifetime, string? expected)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        claims["exp"] = (long)claims["iat"]! + lifetime;
        claims["nbf"] = claims["iat"]!.DeepClone();

        Assert.Equal(expected, Verify(hub, claims).Code);
    }

    [Theory]
    [InlineData("nbf")]
    [InlineData("iat")]
    public void A_start_after_the_expiry_is_invalid(string claim)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        claims[claim] = (long)claims["exp"]! + 1;

        Assert.Equal("lifetime", Verify(hub, claims).Detail);
    }

    [Theory]
    [InlineData(-61, "AUTHORIZATION_EXPIRED")]
    [InlineData(-60, null)]
    [InlineData(0, null)]
    [InlineData(89, null)]
    [InlineData(90, "AUTHORIZATION_EXPIRED")]
    [InlineData(91, "AUTHORIZATION_EXPIRED")]
    [InlineData(120, "AUTHORIZATION_EXPIRED")]
    public void Only_the_start_takes_a_skew_and_the_expiry_is_strict(int secondsFromNow, string? expected)
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();

        // nbf is Now - 30 and exp is Now + 90. The host clock is Now + offset: the 30 second skew covers a start up to
        // 30 seconds ahead (offset -60), and at exp itself (offset 90) the authorization is already over: no skew after exp.
        Assert.Equal(Vectors.Now - 30, (long)claims["nbf"]!);
        Assert.Equal(Vectors.Now + 90, (long)claims["exp"]!);
        Assert.Equal(expected, Verify(hub, claims, now: Vectors.Now + secondsFromNow).Code);
    }

    [Fact]
    public void The_title_is_counted_in_code_points()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode accepted = hub.SelectionClaims();
        accepted["consent"]!["document_title"] = string.Concat(Enumerable.Repeat("\U0001F4C4", 200));
        JsonNode refused = hub.SelectionClaims();
        refused["consent"]!["document_title"] = string.Concat(Enumerable.Repeat("\U0001F4C4", 201));

        Assert.True(Verify(hub, accepted).Succeeded);
        Assert.Equal("claims schema", Verify(hub, refused).Detail);
    }

    [Fact]
    public void The_policy_of_the_signing_verifier_is_not_the_policy_of_the_selection()
    {
        Assert.Equal(180, SelectionVerificationPolicy.Default.MaxLifetimeSeconds);
        Assert.Equal(300, VerificationPolicy.Default.MaxLifetimeSeconds);
        Assert.Equal(30, SelectionVerificationPolicy.Default.NotBeforeSkewSeconds);
    }

    [Fact]
    public void The_origin_is_the_issuer_the_instance_and_the_one_the_extension_reports()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        JsonNode otherOrigin = hub.SelectionClaims();
        otherOrigin["origin"] = "https://console.a.example.invalid";

        Assert.Equal("ORIGIN_DENIED", Verify(hub, claims, origin: "https://console.a.example.invalid").Code);
        Assert.Equal("ORIGIN_DENIED", Verify(hub, claims, origin: hub.Issuer + ":8443").Code);
        Assert.Equal("ORIGIN_DENIED", Verify(hub, otherOrigin, origin: "https://console.a.example.invalid").Code);
        Assert.Equal("ORIGIN_DENIED", Verify(hub, otherOrigin).Code);
    }

    [Fact]
    public void The_compact_form_is_limited_and_canonical()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        string token = hub.SignSelection(claims);
        string[] parts = token.Split('.');

        Assert.Equal("compact form", Verify(hub, claims, token: "a.b.c").Detail);
        Assert.Equal("compact form", Verify(hub, claims, token: new string('a', 8190) + "..").Detail);
        // The limit itself: 8193 well-formed characters are refused for their length, 8192 get past the compact form check.
        Assert.Equal("compact form", Verify(hub, claims, token: new string('a', 8189) + ".a.a").Detail);
        Assert.NotEqual("compact form", Verify(hub, claims, token: new string('a', 8188) + ".a.a").Detail);
        Assert.Equal("compact form", Verify(hub, claims, token: token + ".extra").Detail);
        // A padded segment is not canonical unpadded Base64url.
        Assert.Equal("compact form", Verify(hub, claims, token: $"{parts[0]}=.{parts[1]}.{parts[2]}").Detail);
    }

    [Fact]
    public void Refusals_never_carry_the_token_the_document_title_or_a_claim()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        claims["consent"]!["document_title"] = "Contrato de TITULAR SINTETICO";
        string token = hub.SignSelection(claims);
        claims["origin"] = "https://other.example.invalid";
        string refused = hub.SignSelection(claims);

        SelectionVerification result = Verify(hub, claims, token: refused);
        SelectionVerification accepted = Verify(hub, hub.SelectionClaims(), token: token);

        Assert.NotNull(result.Detail);
        Assert.DoesNotContain("TITULAR", result.Detail!, StringComparison.Ordinal);
        Assert.DoesNotContain(refused, result.Detail!, StringComparison.Ordinal);
        Assert.Null(result.Claims);
        Assert.DoesNotContain("TITULAR", accepted.Claims!.ToString(), StringComparison.Ordinal);
        Assert.Equal(nameof(SelectionClaims), accepted.Claims.ToString());
    }

    [Fact]
    public void A_removal_followed_by_re_enrollment_of_the_same_key_produces_another_binding()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode claims = hub.SelectionClaims();
        SelectionVerification first = Verify(hub, claims);
        TrustedInstance again = hub.Record with { PinIds = new Dictionary<string, string> { ["kid-a"] = "01936f3c-0000-7000-8000-00000000f001" } };
        TrustSnapshot reenrolled = (new TrustSnapshot([again]) with { StoreId = hub.Trust.StoreId, Generation = hub.Trust.Generation + 2 });
        SelectionVerification second = Verify(hub, claims, trust: reenrolled);

        Assert.True(first.Succeeded && second.Succeeded);
        Assert.False(first.Binding!.SameAs(second.Binding));
        Assert.True(hub.Trust.Holds(first.Binding));
        Assert.False(reenrolled.Holds(first.Binding));
    }

    [Fact]
    public void The_existing_signing_verifier_still_accepts_its_own_authorization()
    {
        using var hub = new Installation("a", "kid-a", InstanceA);
        JsonNode signing = hub.Claims(Certificate);

        Verification result = AuthorizationVerifier.Verify(hub.Command(signing), hub.Trust, Vectors.Now, VerificationPolicy.Default);

        Assert.True(result.Succeeded, result.Detail);
    }
}
