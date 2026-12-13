// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SignPort.Contracts;

namespace SignPort.Security;

public enum ProvisionStatus
{
    Done,
    InvalidArgument,
    FetchFailed,
    IdentityMismatch,
    KeyMismatch,
    Conflict,
    NotFound,
    StoreRejected,
}

/// <summary>A refusal or failure, with the exception only so that its type can be logged.</summary>
public sealed record ProvisionResult(ProvisionStatus Status, Exception? Failure = null);

/// <summary>
/// The only way trust enters the store (plan P2 §6.5, P2-D6): the operator supplies issuer, instance id,
/// key ids and thumbprints read on the Hub server; the host fetches the installation identity and keys
/// from that issuer only, and stores a key only when everything matches. Nothing is trusted on first use,
/// the jwks_uri member is never followed and a signing request never causes a fetch.
/// </summary>
public sealed class TrustProvisioner(TrustStore store, Func<HttpMessageHandler> transport)
{
    private const int MaxResponseBytes = 16_384;
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(15);

    /// <summary>Platform TLS validation, system proxy, no redirect, cookie, credential or retry policy of ours. Also the consume transport.</summary>
    public static SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        PreAuthenticate = false,
        ActivityHeadersPropagator = null,
        MaxResponseHeadersLength = 16,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        // The default skips revocation; a revoked or unverifiable certificate must fail.
        SslOptions = { CertificateRevocationCheckMode = X509RevocationMode.Online },
    };

    /// <summary>A new installation. An instance or issuer already present must be removed first.</summary>
    public Task<ProvisionResult> AddAsync(string issuer, string instanceId, IReadOnlyDictionary<string, string> pins) =>
        PinAsync(issuer, instanceId, pins, addToExisting: false);

    /// <summary>Another key of an installation already trusted; the issuer is the stored one.</summary>
    public async Task<ProvisionResult> AddKeysAsync(string instanceId, IReadOnlyDictionary<string, string> pins)
    {
        TrustedInstance? known;
        try
        {
            known = store.Load().Instances.FirstOrDefault(i => i.InstanceId == instanceId);
        }
        catch (TrustStoreException exception)
        {
            return new(ProvisionStatus.StoreRejected, exception);
        }

        return known is null
            ? new(ProvisionStatus.NotFound)
            : await PinAsync(known.Issuer, instanceId, pins, addToExisting: true).ConfigureAwait(false);
    }

    public ProvisionResult Remove(string instanceId, string? kid = null) => Change(snapshot =>
    {
        TrustedInstance known = snapshot.Instances.FirstOrDefault(i => i.InstanceId == instanceId)
            ?? throw new Refusal(ProvisionStatus.NotFound);
        var others = snapshot.Instances.Where(i => i != known).ToList();
        if (kid is null)
        {
            return new TrustSnapshot(others);
        }

        var keys = known.Keys.Where(k => k.Kid != kid).ToList();
        if (keys.Count == known.Keys.Count)
        {
            throw new Refusal(ProvisionStatus.NotFound);
        }

        // An installation without keys trusts nothing: the record goes with its last key.
        if (keys.Count > 0)
        {
            others.Add(known with { Keys = keys });
        }

        return new TrustSnapshot(others);
    });

    private async Task<ProvisionResult> PinAsync(string issuer, string instanceId, IReadOnlyDictionary<string, string> pins, bool addToExisting)
    {
        ArgumentNullException.ThrowIfNull(pins);
        if (issuer.Length > 255 || !Patterns.HttpsOrigin().IsMatch(issuer) || !Patterns.Uuid().IsMatch(instanceId)
            || pins.Count is < 1 or > 10
            || pins.Any(p => p.Key.Length > 64 || !Patterns.KeyId().IsMatch(p.Key) || Base64UrlStrict.Decode(p.Value) is not { Length: 32 }))
        {
            return new(ProvisionStatus.InvalidArgument);
        }

        InstanceInfo? instance;
        IReadOnlyList<PublicJwk> published;
        try
        {
            JsonElement identity = await GetAsync(issuer + "/api/v1/instance").ConfigureAwait(false);
            if (!AuthorizationSchemas.TryReadInstance(identity, out instance))
            {
                return new(ProvisionStatus.FetchFailed);
            }

            if (instance!.Issuer != issuer || instance.InstanceId != instanceId || !instance.NativeProtocols.Contains(Protocol.Version))
            {
                return new(ProvisionStatus.IdentityMismatch);
            }

            JsonElement keys = await GetAsync(issuer + "/.well-known/jwks.json").ConfigureAwait(false);
            if (!AuthorizationSchemas.TryReadJwks(keys, out published))
            {
                return new(ProvisionStatus.FetchFailed);
            }
        }
        catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException or IOException or UriFormatException)
        {
            return new(ProvisionStatus.FetchFailed, exception);
        }

        var pinned = new List<PublicJwk>();
        foreach ((string kid, string thumbprint) in pins)
        {
            PublicJwk[] candidates = [.. published.Where(k => k.Kid == kid)];
            if (candidates.Length != 1 || !Es256.IsUsable(candidates[0]) || Es256.Thumbprint(candidates[0]) != thumbprint)
            {
                return new(ProvisionStatus.KeyMismatch);
            }

            pinned.Add(candidates[0]);
        }

        return Change(snapshot =>
        {
            TrustedInstance? known = snapshot.Instances.FirstOrDefault(i => i.InstanceId == instanceId);
            bool conflict = addToExisting
                ? known is null || known.Issuer != issuer
                : known is not null || snapshot.Instances.Any(i => i.Issuer == issuer);

            // A kid already pinned, for this installation or another, is never replaced or duplicated.
            if (conflict || pinned.Any(k => snapshot.Find(k.Kid).Count > 0))
            {
                throw new Refusal(ProvisionStatus.Conflict);
            }

            var next = snapshot.Instances.Where(i => i != known).ToList();
            next.Add(new TrustedInstance(instanceId, issuer, [.. known?.Keys ?? [], .. pinned]));
            return new TrustSnapshot(next);
        });
    }

    private ProvisionResult Change(Func<TrustSnapshot, TrustSnapshot> change)
    {
        try
        {
            store.Update(change);
            return new(ProvisionStatus.Done);
        }
        catch (Refusal refusal)
        {
            return new(refusal.Status);
        }
        catch (Exception exception) when (exception is TrustStoreException or IOException or UnauthorizedAccessException)
        {
            return new(ProvisionStatus.StoreRejected, exception);
        }
    }

    /// <summary>One GET: 200, JSON, at most 16 KiB, strictly parsed; anything else is an HttpRequestException.</summary>
    private async Task<JsonElement> GetAsync(string url)
    {
        using var cancel = new CancellationTokenSource(Deadline);
        using var http = new HttpMessageInvoker(transport());
        using var request = new HttpRequestMessage(HttpMethod.Get, url)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        request.Headers.Accept.ParseAdd("application/json");
        using HttpResponseMessage response = await http.SendAsync(request, cancel.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != "application/json")
        {
            throw new HttpRequestException("Unexpected response.");
        }

        using Stream body = await response.Content.ReadAsStreamAsync(cancel.Token).ConfigureAwait(false);
        var content = new byte[MaxResponseBytes + 1];
        int length = await body.ReadAtLeastAsync(content, content.Length, throwOnEndOfStream: false, cancel.Token).ConfigureAwait(false);
        return length <= MaxResponseBytes && StrictJson.TryParse(content.AsMemory(0, length), 8, out JsonElement parsed)
            ? parsed
            : throw new HttpRequestException("Unexpected body.");
    }

#pragma warning disable CA1032, CA1064 // Private control flow: aborts an update with a fixed status.
    private sealed class Refusal(ProvisionStatus status) : Exception
    {
        public ProvisionStatus Status { get; } = status;
    }
#pragma warning restore CA1032, CA1064
}
