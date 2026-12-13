// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Text.Json;
using SignPort.Contracts;

namespace SignPort.Security;

/// <summary>One trusted installation: its identity and the keys the operator pinned for it.</summary>
public sealed record TrustedInstance(string InstanceId, string Issuer, IReadOnlyList<PublicJwk> Keys)
{
    /// <summary>The only place an authorization verified by these keys may be consumed.</summary>
    public Uri ConsumeEndpoint => new(Issuer + "/api/v1/local/authorizations/consume");
}

/// <summary>The trust records as read at one moment.</summary>
public sealed record TrustSnapshot(IReadOnlyList<TrustedInstance> Instances)
{
    public static TrustSnapshot Empty { get; } = new([]);

    /// <summary>Every pinned key with this id, across all instances. Anything but exactly one is refused.</summary>
    public IReadOnlyList<(TrustedInstance Instance, PublicJwk Key)> Find(string kid) =>
        [.. from instance in Instances from key in instance.Keys where key.Kid == kid select (instance, key)];
}

/// <summary>The store is missing its integrity: nothing in it may be used.</summary>
public sealed class TrustStoreException : Exception
{
    public TrustStoreException()
    {
    }

    public TrustStoreException(string message)
        : base(message)
    {
    }

    public TrustStoreException(string message, Exception inner)
        : base(message, inner)
    {
    }
}

/// <summary>
/// trust.json in the user's profile. Public keys only; integrity rests on the profile ACL (plan P2 §6.5).
/// Readers see the previous or the next version, never a partial one: writers are serialized by a lock
/// file and replace the store by renaming a fully written file over it.
/// </summary>
public sealed class TrustStore
{
    private const int MaxBytes = 65_536;
    private const int MaxInstances = 32;
    private const int MaxKeys = 10;
    private const int Attempts = 200;
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(50);
    private readonly string directory;

    public TrustStore(string directory)
    {
        // A relative directory would follow the working directory, which the caller chooses.
        if (!Path.IsPathFullyQualified(directory))
        {
            throw new TrustStoreException("The trust directory is not an absolute path.");
        }

        this.directory = directory;
    }

    private string StorePath => Path.Combine(directory, "trust.json");

    /// <summary>A missing store is empty; anything unreadable or inconsistent throws.</summary>
    public TrustSnapshot Load()
    {
        try
        {
            byte[]? content = Retry(() =>
            {
                try
                {
                    using var file = new FileStream(StorePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    var buffer = new byte[MaxBytes + 1];
                    int length = file.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
                    return buffer[..length];
                }
                catch (FileNotFoundException)
                {
                    return null;
                }
                catch (DirectoryNotFoundException)
                {
                    return null;
                }
            });
            return content is null ? TrustSnapshot.Empty : Parse(content);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new TrustStoreException("The trust store cannot be read.", exception);
        }
    }

    /// <summary>
    /// Applies one change to the current content under the writer lock. The change throws to abort; an
    /// unreadable current store is never overwritten.
    /// </summary>
    public void Update(Func<TrustSnapshot, TrustSnapshot> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        Directory.CreateDirectory(directory);
        using FileStream writer = Retry(() => new FileStream(
            Path.Combine(directory, "trust.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None));
        byte[] content = Serialize(change(Load()));
        _ = Parse(content);

        string temporary = StorePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(content);
                file.Flush(flushToDisk: true);
            }

            _ = Retry(() =>
            {
                File.Move(temporary, StorePath, overwrite: true);
                return true;
            });
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    /// <summary>Sharing violations between a reader, a writer and a rename are short; wait them out.</summary>
    private static T Retry<T>(Func<T> action)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                return action();
            }
            catch (Exception exception) when (attempt < Attempts && exception is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(Pause);
            }
        }
    }

    private static byte[] Serialize(TrustSnapshot snapshot)
    {
        var buffer = new ArrayBufferWriter<byte>(1024);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", 1);
            writer.WriteStartArray("instances");
            foreach (TrustedInstance instance in snapshot.Instances)
            {
                writer.WriteStartObject();
                writer.WriteString("instance_id", instance.InstanceId);
                writer.WriteString("issuer", instance.Issuer);
                writer.WriteStartArray("keys");
                foreach (PublicJwk key in instance.Keys)
                {
                    writer.WriteStartObject();
                    writer.WriteStartObject("jwk");
                    writer.WriteString("kty", "EC");
                    writer.WriteString("crv", "P-256");
                    writer.WriteString("x", key.X);
                    writer.WriteString("y", key.Y);
                    writer.WriteString("kid", key.Kid);
                    writer.WriteString("use", "sig");
                    writer.WriteString("alg", "ES256");
                    writer.WriteEndObject();
                    writer.WriteString("thumbprint", Es256.Thumbprint(key));
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    private static TrustSnapshot Parse(byte[] content)
    {
        if (content.Length > MaxBytes
            || !StrictJson.TryParse(content, maxDepth: 8, out JsonElement root)
            || !IsObject(root, "version", "instances")
            || root.GetProperty("version") is not { ValueKind: JsonValueKind.Number } version
            || !version.TryGetInt32(out int number) || number != 1
            || root.GetProperty("instances") is not { ValueKind: JsonValueKind.Array } instances
            || instances.GetArrayLength() > MaxInstances)
        {
            throw Inconsistent();
        }

        var read = new List<TrustedInstance>();
        var identities = new HashSet<string>(StringComparer.Ordinal);
        var issuers = new HashSet<string>(StringComparer.Ordinal);
        var kids = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement instance in instances.EnumerateArray())
        {
            if (!IsObject(instance, "instance_id", "issuer", "keys")
                || Text(instance, "instance_id") is not { } id || !Patterns.Uuid().IsMatch(id) || !identities.Add(id)
                || Text(instance, "issuer") is not { Length: <= 255 } issuer || !Patterns.HttpsOrigin().IsMatch(issuer) || !issuers.Add(issuer)
                || instance.GetProperty("keys") is not { ValueKind: JsonValueKind.Array } keys
                || keys.GetArrayLength() is < 1 or > MaxKeys)
            {
                throw Inconsistent();
            }

            var pinned = new List<PublicJwk>();
            foreach (JsonElement entry in keys.EnumerateArray())
            {
                if (!IsObject(entry, "jwk", "thumbprint")
                    || !AuthorizationSchemas.TryReadJwk(entry.GetProperty("jwk"), out PublicJwk? key)
                    || !kids.Add(key!.Kid)
                    || !Es256.IsUsable(key)
                    || Text(entry, "thumbprint") != Es256.Thumbprint(key))
                {
                    throw Inconsistent();
                }

                pinned.Add(key);
            }

            read.Add(new TrustedInstance(id, issuer, pinned));
        }

        return new TrustSnapshot(read);
    }

    private static TrustStoreException Inconsistent() => new("The trust store is inconsistent.");

    private static bool IsObject(JsonElement value, params string[] members) =>
        value.ValueKind == JsonValueKind.Object
        && value.EnumerateObject().Count() == members.Length
        && members.All(name => value.TryGetProperty(name, out _));

    private static string? Text(JsonElement value, string name) =>
        value.GetProperty(name) is { ValueKind: JsonValueKind.String } text ? text.GetString() : null;
}
