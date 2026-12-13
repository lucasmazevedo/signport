// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using SignPort.Contracts;

namespace SignPort.Security;

public enum ConsumeOutcome
{
    Consumed,
    Invalid,
    Replay,
    Revoked,
    Expired,
    Failed,
}

public interface IAuthorizationConsumer
{
    /// <summary>One request to the endpoint of the verifying trust record; never repeated.</summary>
    ConsumeOutcome Consume(Uri endpoint, SignHashCommand command, AuthorizationClaims claims, CancellationToken cancel);
}

/// <summary>
/// The online consumption of hub-authorization.v1.yaml. Each call owns a new handler, so no pooled
/// connection is ever reused and the runtime has nothing to retry on. A transport failure, a timeout or
/// a cancellation throws: it never shows that the Hub did not consume.
/// </summary>
public sealed class HttpConsumeClient(Func<SocketsHttpHandler> transport, TimeSpan? deadline = null) : IAuthorizationConsumer
{
    public static readonly TimeSpan Deadline = TimeSpan.FromSeconds(10);
    private const int MaxResponseBytes = 16_384;

    public ConsumeOutcome Consume(Uri endpoint, SignHashCommand command, AuthorizationClaims claims, CancellationToken cancel) =>
        ConsumeAsync(endpoint, command, claims, cancel).GetAwaiter().GetResult();

    private async Task<ConsumeOutcome> ConsumeAsync(Uri endpoint, SignHashCommand command, AuthorizationClaims claims, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(claims);
        if (endpoint.Scheme != Uri.UriSchemeHttps)
        {
            return ConsumeOutcome.Failed;
        }

        var body = new ArrayBufferWriter<byte>(4096);
        using (var writer = new Utf8JsonWriter(body))
        {
            writer.WriteStartObject();
            writer.WriteString("authorization", command.Authorization);
            writer.WriteString("attempt_id", command.AttemptId);
            writer.WriteString("certificate_sha256", command.CertificateSha256);
            writer.WriteString("signed_attributes_digest_b64", command.SignedAttributesDigestB64);
            writer.WriteEndObject();
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(deadline ?? Deadline);
        using SocketsHttpHandler handler = transport();
        using var http = new HttpMessageInvoker(handler, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(body.WrittenSpan.ToArray()),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.ExpectContinue = false;

        using HttpResponseMessage response = await http.SendAsync(request, limit.Token).ConfigureAwait(false);
        if (response.Content.Headers.ContentType?.MediaType != "application/json")
        {
            return ConsumeOutcome.Failed;
        }

        using Stream stream = await response.Content.ReadAsStreamAsync(limit.Token).ConfigureAwait(false);
        var content = new byte[MaxResponseBytes + 1];
        int length = await stream.ReadAtLeastAsync(content, content.Length, throwOnEndOfStream: false, limit.Token).ConfigureAwait(false);
        return length <= MaxResponseBytes && StrictJson.TryParse(content.AsMemory(0, length), 8, out JsonElement json)
            ? Classify((int)response.StatusCode, json, claims)
            : ConsumeOutcome.Failed;
    }

    /// <summary>
    /// Positive only for a schema-valid 200 about this attempt and this jti. A refusal is definitive only
    /// for a code the contract declares for that status; everything else is ambiguous.
    /// </summary>
    private static ConsumeOutcome Classify(int status, JsonElement json, AuthorizationClaims claims)
    {
        if (status == 200)
        {
            return AuthorizationSchemas.TryReadConsumeResponse(json, out string attemptId, out string jti)
                && attemptId == claims.AttemptId && jti == claims.Jti
                    ? ConsumeOutcome.Consumed
                    : ConsumeOutcome.Failed;
        }

        if (!AuthorizationSchemas.TryReadHttpError(json, out string code))
        {
            return ConsumeOutcome.Failed;
        }

        return (status, code) switch
        {
            (401, "AUTHORIZATION_INVALID") => ConsumeOutcome.Invalid,
            (409, "REPLAY") => ConsumeOutcome.Replay,
            (409, "AUTHORIZATION_REVOKED" or "ATTEMPT_NOT_ACTIVE") => ConsumeOutcome.Revoked,
            (410, "AUTHORIZATION_EXPIRED") => ConsumeOutcome.Expired,
            _ => ConsumeOutcome.Failed,
        };
    }
}
