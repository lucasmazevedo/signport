// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using static SignPort.Contracts.Shape;

namespace SignPort.Contracts;

/// <summary>
/// Closed validators of the authorization v1 schemas. Parity is tested against
/// fixtures/v1/authorization/*.cases.json.
/// </summary>
public static class AuthorizationSchemas
{
    public static bool TryReadHeader(JsonElement header, out string kid)
    {
        kid = "";
        if (!Closed(header, ["alg", "typ", "kid"])
            || !Constant(header.GetProperty("alg"), "ES256")
            || !Constant(header.GetProperty("typ"), "signport-local-authz+jwt")
            || !Matches(header.GetProperty("kid"), Patterns.KeyId(), maxLength: 64))
        {
            return false;
        }

        kid = header.GetProperty("kid").GetString()!;
        return true;
    }

    public static bool TryReadConsent(JsonElement value, out ConsentManifest? consent)
    {
        consent = null;
        if (!Closed(value, ["manifest_version", "instance", "purpose", "signer", "document", "certificate", "item_count"])
            || !Integer(value.GetProperty("manifest_version"), 1, 1)
            || !Integer(value.GetProperty("item_count"), 1, 1)
            || !Text(value.GetProperty("purpose"), 200))
        {
            return false;
        }

        JsonElement instance = value.GetProperty("instance");
        JsonElement signer = value.GetProperty("signer");
        JsonElement document = value.GetProperty("document");
        JsonElement certificate = value.GetProperty("certificate");
        if (!Closed(instance, ["instance_id", "name", "origin"])
            || !Matches(instance.GetProperty("instance_id"), Patterns.Uuid())
            || !Text(instance.GetProperty("name"), 200)
            || !Matches(instance.GetProperty("origin"), Patterns.HttpsOrigin(), maxLength: 255)
            || !Closed(signer, ["display_name"])
            || !Text(signer.GetProperty("display_name"), 200)
            || !Closed(document, ["title", "version_number", "document_sha256"])
            || !Text(document.GetProperty("title"), 200)
            || !Integer(document.GetProperty("version_number"), 1, 1_000_000)
            || !Matches(document.GetProperty("document_sha256"), Patterns.Sha256Hex())
            || !Closed(certificate, ["subject", "certificate_sha256"])
            || !Text(certificate.GetProperty("subject"), 500)
            || !Matches(certificate.GetProperty("certificate_sha256"), Patterns.Sha256Hex()))
        {
            return false;
        }

        consent = new ConsentManifest(
            instance.GetProperty("instance_id").GetString()!,
            instance.GetProperty("name").GetString()!,
            instance.GetProperty("origin").GetString()!,
            value.GetProperty("purpose").GetString()!,
            signer.GetProperty("display_name").GetString()!,
            document.GetProperty("title").GetString()!,
            document.GetProperty("version_number").GetInt32(),
            document.GetProperty("document_sha256").GetString()!,
            certificate.GetProperty("subject").GetString()!,
            certificate.GetProperty("certificate_sha256").GetString()!,
            value);
        return true;
    }

    public static bool TryReadClaims(JsonElement value, out AuthorizationClaims? claims)
    {
        claims = null;
        ReadOnlySpan<string> uuids = ["jti", "instance_id", "tenant_id", "user_id", "transaction_id", "attempt_id", "preparation_id"];
        if (!Closed(value, [
                "iss", "aud", "iat", "nbf", "exp", "jti", "instance_id", "tenant_id", "user_id", "transaction_id", "attempt_id",
                "preparation_id", "origin", "document", "certificate_sha256", "signed_attributes_digest_b64", "digest_algorithm",
                "signature_algorithm", "purpose", "consent", "consent_manifest_sha256"]))
        {
            return false;
        }

        foreach (string name in uuids)
        {
            if (!Matches(value.GetProperty(name), Patterns.Uuid()))
            {
                return false;
            }
        }

        JsonElement document = value.GetProperty("document");
        if (!Matches(value.GetProperty("iss"), Patterns.HttpsOrigin(), maxLength: 255)
            || !Constant(value.GetProperty("aud"), "org.signport.nativehost")
            || !Integer(value.GetProperty("iat"), 0, MaxUnixTime)
            || !Integer(value.GetProperty("nbf"), 0, MaxUnixTime)
            || !Integer(value.GetProperty("exp"), 0, MaxUnixTime)
            || !Matches(value.GetProperty("origin"), Patterns.HttpsOrigin(), maxLength: 255)
            || !Closed(document, ["document_id", "version_id", "document_sha256"])
            || !Matches(document.GetProperty("document_id"), Patterns.Uuid())
            || !Matches(document.GetProperty("version_id"), Patterns.Uuid())
            || !Matches(document.GetProperty("document_sha256"), Patterns.Sha256Hex())
            || !Matches(value.GetProperty("certificate_sha256"), Patterns.Sha256Hex())
            || !Matches(value.GetProperty("signed_attributes_digest_b64"), Patterns.Sha256Base64())
            || !Constant(value.GetProperty("digest_algorithm"), "SHA-256")
            || !Constant(value.GetProperty("signature_algorithm"), "RSA_PKCS1_V1_5")
            || !Text(value.GetProperty("purpose"), 200)
            || !TryReadConsent(value.GetProperty("consent"), out ConsentManifest? consent)
            || !Matches(value.GetProperty("consent_manifest_sha256"), Patterns.Sha256Hex()))
        {
            return false;
        }

        claims = new AuthorizationClaims(
            value.GetProperty("iss").GetString()!,
            value.GetProperty("iat").GetInt64(),
            value.GetProperty("nbf").GetInt64(),
            value.GetProperty("exp").GetInt64(),
            value.GetProperty("jti").GetString()!,
            value.GetProperty("instance_id").GetString()!,
            value.GetProperty("attempt_id").GetString()!,
            value.GetProperty("origin").GetString()!,
            document.GetProperty("document_sha256").GetString()!,
            value.GetProperty("certificate_sha256").GetString()!,
            value.GetProperty("signed_attributes_digest_b64").GetString()!,
            value.GetProperty("digest_algorithm").GetString()!,
            value.GetProperty("signature_algorithm").GetString()!,
            value.GetProperty("purpose").GetString()!,
            consent!,
            value.GetProperty("consent_manifest_sha256").GetString()!);
        return true;
    }

    /// <summary>ConsumeAuthorizationResponse; status is the constant "consumed".</summary>
    public static bool TryReadConsumeResponse(JsonElement value, out string attemptId, out string jti)
    {
        attemptId = jti = "";
        if (!Closed(value, ["authorization_id", "attempt_id", "jti", "status", "consumed_at"])
            || !Matches(value.GetProperty("authorization_id"), Patterns.Uuid())
            || !Matches(value.GetProperty("attempt_id"), Patterns.Uuid())
            || !Matches(value.GetProperty("jti"), Patterns.Uuid())
            || !Constant(value.GetProperty("status"), "consumed")
            || !Matches(value.GetProperty("consumed_at"), Patterns.Timestamp(), maxLength: 40))
        {
            return false;
        }

        attemptId = value.GetProperty("attempt_id").GetString()!;
        jti = value.GetProperty("jti").GetString()!;
        return true;
    }

    /// <summary>HttpError of errors.schema.json: only the code is used; the message is never read.</summary>
    public static bool TryReadHttpError(JsonElement value, out string code)
    {
        code = "";
        if (!Closed(value, ["code", "message", "correlation_id", "retryable"], ["details"])
            || value.GetProperty("code") is not { ValueKind: JsonValueKind.String } text
            || !Text(value.GetProperty("message"), 500)
            || !Matches(value.GetProperty("correlation_id"), Patterns.Uuid())
            || value.GetProperty("retryable").ValueKind is not (JsonValueKind.True or JsonValueKind.False)
            || (value.TryGetProperty("details", out JsonElement details) && !FieldErrors(details)))
        {
            return false;
        }

        code = text.GetString()!;
        return true;
    }

    private static bool FieldErrors(JsonElement details) =>
        details.ValueKind == JsonValueKind.Array && details.GetArrayLength() <= 50
        && details.EnumerateArray().All(item => Closed(item, ["pointer", "reason"])
            && item.GetProperty("pointer").ValueKind == JsonValueKind.String
            && Text(item.GetProperty("reason"), 200));

    public static bool TryReadJwk(JsonElement value, out PublicJwk? jwk)
    {
        jwk = null;
        if (!Closed(value, ["kty", "crv", "x", "y", "kid", "use", "alg"])
            || !Constant(value.GetProperty("kty"), "EC")
            || !Constant(value.GetProperty("crv"), "P-256")
            || !Matches(value.GetProperty("x"), Patterns.Coordinate(), maxLength: 43)
            || !Matches(value.GetProperty("y"), Patterns.Coordinate(), maxLength: 43)
            || !Matches(value.GetProperty("kid"), Patterns.KeyId(), maxLength: 64)
            || !Constant(value.GetProperty("use"), "sig")
            || !Constant(value.GetProperty("alg"), "ES256"))
        {
            return false;
        }

        jwk = new PublicJwk(value.GetProperty("kid").GetString()!, value.GetProperty("x").GetString()!, value.GetProperty("y").GetString()!);
        return true;
    }

    public static bool TryReadJwks(JsonElement value, out IReadOnlyList<PublicJwk> keys)
    {
        keys = [];
        if (!Closed(value, ["keys"])
            || value.GetProperty("keys") is not { ValueKind: JsonValueKind.Array } array
            || array.GetArrayLength() is < 1 or > 10)
        {
            return false;
        }

        var read = new List<PublicJwk>();
        foreach (JsonElement entry in array.EnumerateArray())
        {
            if (!TryReadJwk(entry, out PublicJwk? jwk))
            {
                return false;
            }

            read.Add(jwk!);
        }

        keys = read;
        return true;
    }

    public static bool TryReadInstance(JsonElement value, out InstanceInfo? instance)
    {
        instance = null;
        if (!Closed(value, [
                "instance_id", "issuer", "name", "hub_version", "api_versions", "native_protocols", "authorization_audience",
                "jwks_uri", "source_code_url"])
            || !Matches(value.GetProperty("instance_id"), Patterns.Uuid())
            || !Matches(value.GetProperty("issuer"), Patterns.HttpsOrigin(), maxLength: 255)
            || !Text(value.GetProperty("name"), 200)
            || !Matches(value.GetProperty("hub_version"), Patterns.SemVer(), maxLength: 64)
            || !Constant(value.GetProperty("authorization_audience"), "org.signport.nativehost")
            || !Matches(value.GetProperty("jwks_uri"), Patterns.HttpsUrl(), maxLength: 2048)
            || !Matches(value.GetProperty("source_code_url"), Patterns.HttpsUrl(), maxLength: 2048)
            || value.GetProperty("api_versions") is not { ValueKind: JsonValueKind.Array } apis
            || apis.GetArrayLength() != 1 || !Constant(apis[0], "v1")
            || value.GetProperty("native_protocols") is not { ValueKind: JsonValueKind.Array } protocols
            || protocols.GetArrayLength() is < 1 or > 1000)
        {
            return false;
        }

        var numbers = new List<int>();
        foreach (JsonElement protocol in protocols.EnumerateArray())
        {
            if (!Integer(protocol, 1, 1000) || numbers.Contains(protocol.GetInt32()))
            {
                return false;
            }

            numbers.Add(protocol.GetInt32());
        }

        instance = new InstanceInfo(
            value.GetProperty("instance_id").GetString()!,
            value.GetProperty("issuer").GetString()!,
            value.GetProperty("authorization_audience").GetString()!,
            numbers);
        return true;
    }
}
