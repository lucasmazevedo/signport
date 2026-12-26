// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Text.Json;
using SignPort.Contracts;

namespace SignPort.Security;

/// <summary>One trusted installation: its identity and the keys the operator pinned for it.</summary>
public sealed record TrustedInstance(string InstanceId, string Issuer, IReadOnlyList<PublicJwk> Keys)
{
    private static readonly IReadOnlyDictionary<string, string> NoPins = new Dictionary<string, string>();

    /// <summary>
    /// The identity of each pinned key by key id (format 2 only; empty for format 1 and for records built in memory).
    /// Only the store assigns it, so whatever a change puts here is ignored when the change is written.
    /// </summary>
    public IReadOnlyDictionary<string, string> PinIds { get; init; } = NoPins;

    /// <summary>The only place an authorization verified by these keys may be consumed.</summary>
    public Uri ConsumeEndpoint => new(Issuer + "/api/v1/local/authorizations/consume");

    public string? PinIdOf(string kid) => PinIds.TryGetValue(kid, out string? id) ? id : null;
}

/// <summary>
/// What an operation is bound to: the store, the installation and the identity of the key pin that verified its
/// authorization. A removal followed by re-enrollment of the same key produces another pin, so it never matches.
/// </summary>
public sealed record TrustBinding(string? StoreId, string InstanceId, string Issuer, string? PinId)
{
    public bool IsComplete => StoreId is not null && PinId is not null;

    /// <summary>Same store, installation and pin. The generation is not part of it: an unrelated change keeps the binding.</summary>
    public bool SameAs(TrustBinding? other) =>
        other is not null && IsComplete && StoreId == other.StoreId && PinId == other.PinId
        && InstanceId == other.InstanceId && Issuer == other.Issuer;
}

/// <summary>The trust records as read at one moment.</summary>
public sealed record TrustSnapshot(IReadOnlyList<TrustedInstance> Instances)
{
    public static TrustSnapshot Empty { get; } = new([]);

    /// <summary>A format 1 store: it has no pin identity, so nothing can be signed under it.</summary>
    public bool Legacy { get; init; }

    /// <summary>The identity of the store (format 2); null for a format 1 store, an empty one and records built in memory.</summary>
    public string? StoreId { get; init; }

    /// <summary>The number of committed writes of the store (format 2); 0 when there is none.</summary>
    public long Generation { get; init; }

    /// <summary>Every pinned key with this id, across all instances. Anything but exactly one is refused.</summary>
    public IReadOnlyList<(TrustedInstance Instance, PublicJwk Key)> Find(string kid) =>
        [.. from instance in Instances from key in instance.Keys where key.Kid == kid select (instance, key)];

    public TrustBinding BindingFor(TrustedInstance instance, PublicJwk key)
    {
        ArgumentNullException.ThrowIfNull(instance);
        ArgumentNullException.ThrowIfNull(key);
        return new TrustBinding(StoreId, instance.InstanceId, instance.Issuer, instance.PinIdOf(key.Kid));
    }

    /// <summary>Whether the pin of this binding is still pinned, for the same installation, in this store.</summary>
    public bool Holds(TrustBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        return binding.IsComplete && StoreId == binding.StoreId
            && Instances.Any(i => i.InstanceId == binding.InstanceId && i.Issuer == binding.Issuer
                && i.Keys.Any(k => i.PinIdOf(k.Kid) == binding.PinId));
    }
}

/// <summary>Why a store could not be used. Nothing in it is used in any of these states.</summary>
public enum TrustStoreProblem
{
    /// <summary>A file is malformed, or not what a store of its format may contain.</summary>
    Inconsistent = 0,

    /// <summary>The files cannot be read or written.</summary>
    Unreadable,

    /// <summary>The store and its anchor do not belong together: a replaced, restored or half-written store.</summary>
    Rollback,

    /// <summary>The writer lock was not obtained in time.</summary>
    Busy,

    /// <summary>The directory or a file is a link, or another account than the current user can reach it: possible tampering.</summary>
    Unsafe,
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

    public TrustStoreException(TrustStoreProblem problem, string message, Exception? inner = null)
        : base(message, inner) => Problem = problem;

    public TrustStoreProblem Problem { get; }
}

/// <summary>How long the store waits for a file that another process holds for a moment.</summary>
public sealed record TrustStoreTiming(int Attempts, TimeSpan Pause)
{
    public static TrustStoreTiming Default { get; } = new(200, TimeSpan.FromMilliseconds(50));
}

/// <summary>What <see cref="TrustStore.Migrate"/> did.</summary>
public enum MigrationOutcome
{
    /// <summary>There is no store: nothing to migrate.</summary>
    NothingToMigrate,

    /// <summary>Format 1 became format 2.</summary>
    Migrated,

    /// <summary>The store was already format 2 and complete.</summary>
    AlreadyCurrent,

    /// <summary>An interrupted migration was completed.</summary>
    Completed,
}

/// <summary>
/// trust.json in the user's profile (format 2, ADR-0019) and its anchor trust.anchor. Public keys only; integrity
/// rests on an access list that names the current user only (<see cref="TrustDirectory"/>). Readers see the previous or the next version, never a partial one:
/// writers are serialized by a lock file and replace each file by renaming a fully written one over it. A reader
/// takes no lock and reads the anchor first, then the store; a writer writes the store first, then the anchor. A reader
/// whose pair stays apart on two reads takes the lock for one last read (see ReadSnapshot), which can wait for a writer.
/// A format 1 store (the P2 format) is still read and written as it is, but it has no pin identity: nothing can be
/// signed under it until the operator migrates it.
/// </summary>
public sealed class TrustStore
{
    private const int MaxBytes = 65_536;
    private const int MaxInstances = 32;
    private const int MaxKeys = 10;
    private readonly string directory;
    private readonly TrustStoreTiming timing;
    private readonly Action? betweenReads;

    /// <param name="directory">The data directory (absolute).</param>
    /// <param name="timing">How long a busy file is waited for; the product uses the default.</param>
    /// <param name="betweenReads">A test seam, called after the anchor was read and before the store is. Never set in the product.</param>
    public TrustStore(string directory, TrustStoreTiming? timing = null, Action? betweenReads = null)
    {
        // A relative directory would follow the working directory, which the caller chooses.
        if (!Path.IsPathFullyQualified(directory))
        {
            throw new TrustStoreException("The trust directory is not an absolute path.");
        }

        this.directory = directory;
        this.timing = timing ?? TrustStoreTiming.Default;
        this.betweenReads = betweenReads;
    }

    private string StorePath => Path.Combine(directory, "trust.json");

    private string AnchorPath => Path.Combine(directory, "trust.anchor");

    private string LockPath => Path.Combine(directory, "trust.lock");

    /// <summary>A missing store is empty; anything unreadable, inconsistent or not matching its anchor throws. When the pair stays apart on two reads it takes (and may create, empty) trust.lock for a last read and can throw Busy.</summary>
    public TrustSnapshot Load() => ReadSnapshot(null, holdsLock: false, CancellationToken.None);

    /// <summary>
    /// Applies one change to the current content under the writer lock. The change throws to abort; an
    /// unreadable current store is never overwritten. A format 2 store gets the next generation and keeps the pin
    /// of every key that stays; a key the change adds gets a new pin. A format 1 store stays format 1.
    /// </summary>
    public void Update(Func<TrustSnapshot, TrustSnapshot> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        Prepare();
        using FileStream writer = Retry(() => OpenLock(), null, CancellationToken.None);
        TrustSnapshot current = ReadSnapshot(null, holdsLock: true, CancellationToken.None);
        TrustSnapshot next = change(current);
        CleanStrayTemporaries();
        if (current.Legacy)
        {
            Replace(StorePath, Serialize(1, null, 0, next.Instances), validate: bytes => Parse(bytes));
            return;
        }

        string storeId = current.StoreId ?? TrustLimits.NewUuid();
        long generation = current.Generation + 1;
        WriteStore(storeId, generation, WithPins(current, next.Instances));
        try
        {
            WriteAnchor(new TrustAnchor(storeId, generation, Migrating: false));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The store is committed, and a caller must not be told otherwise: a removal that took effect is not a failure.
            // The anchor stays one generation behind, which a reader accepts and which is the residual of an ordinary write
            // that dies between its two files (ADR-0019). The next writer brings it up to date.
        }
    }

    /// <summary>
    /// The release decision of ADR-0019: takes the writer lock, reads the store and lets <paramref name="decide"/>
    /// judge it while the lock is held, so that the decision is ordered against every removal. The whole call, the
    /// lock wait and the read included, is bounded by <paramref name="deadline"/> on a monotonic clock (it can overshoot by one pause and one attempt); the lock is held for the read only.
    /// Throws <see cref="TrustStoreException"/> when the lock or the store cannot be had in time, or the store is
    /// inconsistent; the caller then does not release.
    /// </summary>
    public bool Authorize(Func<TrustSnapshot, bool> decide, TimeSpan deadline, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(decide);
        long until = Environment.TickCount64 + (long)deadline.TotalMilliseconds;
        if (!Directory.Exists(directory))
        {
            return decide(ReadSnapshot(until, holdsLock: false, cancel));
        }

        FileStream writer;
        try
        {
            writer = Retry(() => OpenLock(), until, cancel);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new TrustStoreException(TrustStoreProblem.Busy, "The trust store lock was not obtained in time.", exception);
        }

        using (writer)
        {
            return decide(ReadSnapshot(until, holdsLock: true, cancel));
        }
    }

    /// <summary>
    /// Turns a format 1 store into format 2 (ADR-0019), or completes an interrupted migration. The caller holds the
    /// signing turn. <paramref name="checkpoint"/> is a test seam called after each durable step; it never runs in
    /// the product.
    /// </summary>
    public MigrationOutcome Migrate(Action<string>? checkpoint = null)
    {
        Prepare();
        using FileStream writer = Retry(() => OpenLock(), null, CancellationToken.None);
        TrustAnchor? anchor = ReadAnchor(null, CancellationToken.None);
        TrustSnapshot? stored = ReadStore(null, CancellationToken.None);
        if (stored is null)
        {
            return anchor is null ? MigrationOutcome.NothingToMigrate : throw Mismatch("The store is missing but its anchor is not.");
        }

        if (!stored.Legacy)
        {
            _ = Reconcile(anchor, stored);
            if (anchor!.Migrating)
            {
                WriteAnchor(anchor with { Migrating = false });
                return MigrationOutcome.Completed;
            }

            return MigrationOutcome.AlreadyCurrent;
        }

        if (anchor is { Migrating: false })
        {
            throw Mismatch("A format 1 store beside an anchor that is not a migration.");
        }

        CleanStrayTemporaries();
        string storeId = TrustLimits.NewUuid();
        IReadOnlyList<TrustedInstance> instances = WithPins(TrustSnapshot.Empty, stored.Instances);
        byte[] content = Serialize(2, storeId, 1, instances);
        TrustSnapshot check = Parse(content);
        if (!SameKeys(stored, check))
        {
            throw new TrustStoreException(TrustStoreProblem.Inconsistent, "The migrated store does not hold the same keys.");
        }

        WriteAnchor(new TrustAnchor(storeId, 1, Migrating: true));
        checkpoint?.Invoke("anchor-marked");
        Replace(StorePath, content, validate: null);
        checkpoint?.Invoke("store-replaced");
        WriteAnchor(new TrustAnchor(storeId, 1, Migrating: false));
        checkpoint?.Invoke("anchor-final");
        return MigrationOutcome.Migrated;
    }

    /// <summary>
    /// Replaces an unusable store with an empty one: deletes the store, its anchor and stray temporary files, then
    /// creates an empty format 2 store with a new identity and a generation above anything found. It never keeps or
    /// merges content: the operator enrolls again.
    /// </summary>
    public void Recover()
    {
        Prepare(discarding: true);
        using FileStream writer = Retry(() => OpenLock(), null, CancellationToken.None);
        long floor = 0;
        try
        {
            floor = Math.Max(floor, ReadAnchor(null, CancellationToken.None)?.Generation ?? 0);
        }
        catch (TrustStoreException)
        {
        }

        try
        {
            floor = Math.Max(floor, ReadStore(null, CancellationToken.None)?.Generation ?? 0);
        }
        catch (TrustStoreException)
        {
        }

        Retry(() => { File.Delete(StorePath); return true; }, null, CancellationToken.None);
        Retry(() => { File.Delete(AnchorPath); return true; }, null, CancellationToken.None);
        CleanStrayTemporaries();
        string storeId = TrustLimits.NewUuid();
        long generation = Math.Min(floor, TrustLimits.MaxGeneration - 1) + 1;
        WriteStore(storeId, generation, []);
        WriteAnchor(new TrustAnchor(storeId, generation, Migrating: false));
    }

    private static TrustStoreException Mismatch(string message) => new(TrustStoreProblem.Rollback, message);

    private static TrustStoreException Inconsistent() => new(TrustStoreProblem.Inconsistent, "The trust store is inconsistent.");

    /// <summary>The directory and everything above it are judged first: opening the lock creates it.</summary>
    private FileStream OpenLock()
    {
        TrustDirectory.RefuseLinkedDirectory(directory);
        return TrustDirectory.OpenLock(LockPath);
    }

    private void Prepare(bool discarding = false) => TrustDirectory.Prepare(directory, StorePath, AnchorPath, LockPath, discarding);

    /// <summary>Sharing violations between a reader, a writer and a rename are short; wait them out, up to a deadline or the attempts.</summary>
    private T Retry<T>(Func<T> action, long? until, CancellationToken cancel)
    {
        for (int attempt = 1; ; attempt++)
        {
            cancel.ThrowIfCancellationRequested();
            try
            {
                return action();
            }
            catch (Exception exception) when ((exception is IOException or UnauthorizedAccessException)
                && (until is null ? attempt < timing.Attempts : Environment.TickCount64 < until))
            {
                Thread.Sleep(timing.Pause);
            }
        }
    }

    /// <summary>
    /// The anchor is read first, then the store; the pair is reconciled (see <see cref="Reconcile"/>). A pair that does
    /// not match is read once more before it is refused: a writer may have changed both files between the two reads.
    /// A writer renames the store and then the anchor, so a pair that is still apart a moment later can be a writer between
    /// its two renames, which no immediate re-read can tell from a real rollback. A caller that does not hold the writer lock
    /// therefore takes it for one last read: every writer holds it for the whole pair, so under it the pair is whole, and a
    /// mismatch seen there is real. A caller that holds the lock already reads a whole pair and never re-enters it.
    /// </summary>
    private TrustSnapshot ReadSnapshot(long? until, bool holdsLock, CancellationToken cancel)
    {
        try
        {
            try
            {
                return ReadPair(until, cancel);
            }
            catch (TrustStoreException exception) when (exception.Problem == TrustStoreProblem.Rollback)
            {
                try
                {
                    return ReadPair(until, cancel);
                }
                catch (TrustStoreException second) when (second.Problem == TrustStoreProblem.Rollback && !holdsLock && Directory.Exists(directory))
                {
                    return ReadPairUnderLock(until, cancel);
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new TrustStoreException(TrustStoreProblem.Unreadable, "The trust store cannot be read.", exception);
        }
    }

    private TrustSnapshot ReadPairUnderLock(long? until, CancellationToken cancel)
    {
        FileStream writer;
        try
        {
            writer = Retry(() => OpenLock(), until, cancel);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new TrustStoreException(TrustStoreProblem.Busy, "The trust store lock was not obtained in time.", exception);
        }

        using (writer)
        {
            return ReadPair(until, cancel);
        }
    }

    private TrustSnapshot ReadPair(long? until, CancellationToken cancel)
    {
        VerifyPlace(until, cancel);
        TrustAnchor? anchor = ReadAnchor(until, cancel);
        betweenReads?.Invoke();
        TrustSnapshot? stored = ReadStore(until, cancel);
        return Reconcile(anchor, stored);
    }

    /// <summary>
    /// Every read starts here: no link anywhere, and once there is a store or an anchor, a directory and a lock file
    /// that only the current user can reach. An empty place is not judged, since nothing in it is trusted.
    /// </summary>
    private void VerifyPlace(long? until, CancellationToken cancel) => Retry(() =>
    {
        TrustDirectory.RefuseLinkedDirectory(directory);
        TrustDirectory.RefuseLink(StorePath);
        TrustDirectory.RefuseLink(AnchorPath);
        TrustDirectory.RefuseLink(LockPath);
        if (TrustDirectory.Attributes(StorePath) is not null || TrustDirectory.Attributes(AnchorPath) is not null)
        {
            TrustDirectory.Verify(directory, LockPath);
        }

        return true;
    }, until, cancel);

    /// <summary>
    /// The store and its anchor must belong together. No store and no anchor is an empty store; a format 1 store is
    /// legacy (alone, or beside the mark of an interrupted migration); a format 2 store needs its anchor, with the same
    /// identity and a generation that is not behind it. Anything else is refused and nothing is used.
    /// </summary>
    private static TrustSnapshot Reconcile(TrustAnchor? anchor, TrustSnapshot? stored)
    {
        if (stored is null)
        {
            return anchor is null ? TrustSnapshot.Empty : throw Mismatch("The store is missing but its anchor is not.");
        }

        if (stored.Legacy)
        {
            return anchor is null || anchor.Migrating ? stored : throw Mismatch("A format 1 store beside an anchor that is not a migration.");
        }

        if (anchor is null)
        {
            throw Mismatch("A format 2 store has no anchor.");
        }

        return anchor.StoreId == stored.StoreId && stored.Generation >= anchor.Generation
            ? stored
            : throw Mismatch("The store does not match its anchor.");
    }

    private TrustAnchor? ReadAnchor(long? until, CancellationToken cancel)
    {
        byte[]? content = ReadFile(AnchorPath, TrustAnchor.MaxBytes, until, cancel);
        return content is null ? null : TrustAnchor.Parse(content);
    }

    private TrustSnapshot? ReadStore(long? until, CancellationToken cancel)
    {
        byte[]? content = ReadFile(StorePath, MaxBytes, until, cancel);
        return content is null ? null : Parse(content);
    }

    private byte[]? ReadFile(string path, int limit, long? until, CancellationToken cancel) => Retry(() =>
    {
        try
        {
            TrustDirectory.RefuseLink(path);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            TrustDirectory.Verify(file);
            var buffer = new byte[limit + 1];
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
    }, until, cancel);

    private void WriteStore(string storeId, long generation, IReadOnlyList<TrustedInstance> instances) =>
        Replace(StorePath, Serialize(2, storeId, generation, instances), validate: bytes => Parse(bytes));

    private void WriteAnchor(TrustAnchor anchor) =>
        Replace(AnchorPath, TrustAnchor.Serialize(anchor), validate: bytes => TrustAnchor.Parse(bytes));

    /// <summary>A file is replaced by writing a complete temporary file, flushing it and renaming it over the target.</summary>
    private void Replace(string path, byte[] content, Action<byte[]>? validate)
    {
        validate?.Invoke(content);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (FileStream file = TrustDirectory.CreateNew(temporary))
            {
                file.Write(content);
                file.Flush(flushToDisk: true);
            }

            _ = Retry(() =>
            {
                File.Move(temporary, path, overwrite: true);
                return true;
            }, null, CancellationToken.None);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    /// <summary>Temporary files left by a writer that died hold copies of the store; the lock holder removes them.</summary>
    private void CleanStrayTemporaries()
    {
        foreach (string pattern in (string[])["trust.json.*.tmp", "trust.anchor.*.tmp"])
        {
            foreach (string stray in Directory.EnumerateFiles(directory, pattern))
            {
                try
                {
                    File.Delete(stray);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    // Best effort: a stray file another program holds does not stop a change, and it is never read.
                }
            }
        }
    }

    /// <summary>
    /// The instances as they will be written: every key that was pinned before, with the same id, key material and
    /// installation keeps its pin; every other key gets a new one.
    /// </summary>
    private static IReadOnlyList<TrustedInstance> WithPins(TrustSnapshot current, IReadOnlyList<TrustedInstance> instances) =>
    [
        .. instances.Select(instance =>
        {
            TrustedInstance? before = current.Instances.FirstOrDefault(i => i.InstanceId == instance.InstanceId && i.Issuer == instance.Issuer);
            var pins = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (PublicJwk key in instance.Keys)
            {
                bool unchanged = before is not null && before.Keys.Any(k => k == key);
                pins[key.Kid] = (unchanged ? before!.PinIdOf(key.Kid) : null) ?? TrustLimits.NewUuid();
            }

            return instance with { PinIds = pins };
        }),
    ];

    private static bool SameKeys(TrustSnapshot left, TrustSnapshot right)
    {
        static HashSet<(string, string, string, string, string)> Set(TrustSnapshot snapshot) =>
            [.. from i in snapshot.Instances from k in i.Keys select (i.InstanceId, i.Issuer, k.Kid, k.X, k.Y)];
        return Set(left).SetEquals(Set(right));
    }

    private static byte[] Serialize(int version, string? storeId, long generation, IReadOnlyList<TrustedInstance> instances)
    {
        var buffer = new ArrayBufferWriter<byte>(1024);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", version);
            if (version == 2)
            {
                writer.WriteString("store_id", storeId);
                writer.WriteNumber("generation", generation);
            }

            writer.WriteStartArray("instances");
            foreach (TrustedInstance instance in instances)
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
                    if (version == 2)
                    {
                        writer.WriteString("pin_id", instance.PinIdOf(key.Kid));
                    }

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
            || root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("version", out JsonElement version) || version.ValueKind != JsonValueKind.Number
            || !version.TryGetInt32(out int number) || number is not (1 or 2))
        {
            throw Inconsistent();
        }

        bool second = number == 2;
        string? storeId = null;
        long generation = 0;
        if (second)
        {
            if (!IsObject(root, "version", "store_id", "generation", "instances")
                || Text(root, "store_id") is not { } id || !Patterns.Uuid().IsMatch(id)
                || root.GetProperty("generation") is not { ValueKind: JsonValueKind.Number } counter
                || !counter.TryGetInt64(out generation) || generation is < 1 or > TrustLimits.MaxGeneration)
            {
                throw Inconsistent();
            }

            storeId = id;
        }
        else if (!IsObject(root, "version", "instances"))
        {
            throw Inconsistent();
        }

        if (root.GetProperty("instances") is not { ValueKind: JsonValueKind.Array } instances || instances.GetArrayLength() > MaxInstances)
        {
            throw Inconsistent();
        }

        var read = new List<TrustedInstance>();
        var identities = new HashSet<string>(StringComparer.Ordinal);
        var issuers = new HashSet<string>(StringComparer.Ordinal);
        var kids = new HashSet<string>(StringComparer.Ordinal);
        var pinIds = new HashSet<string>(StringComparer.Ordinal);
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
            var pins = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (JsonElement entry in keys.EnumerateArray())
            {
                if (!(second ? IsObject(entry, "jwk", "thumbprint", "pin_id") : IsObject(entry, "jwk", "thumbprint"))
                    || !AuthorizationSchemas.TryReadJwk(entry.GetProperty("jwk"), out PublicJwk? key)
                    || !kids.Add(key!.Kid)
                    || !Es256.IsUsable(key)
                    || Text(entry, "thumbprint") != Es256.Thumbprint(key))
                {
                    throw Inconsistent();
                }

                if (second)
                {
                    if (Text(entry, "pin_id") is not { } pin || !Patterns.Uuid().IsMatch(pin) || !pinIds.Add(pin))
                    {
                        throw Inconsistent();
                    }

                    pins[key.Kid] = pin;
                }

                pinned.Add(key);
            }

            read.Add(new TrustedInstance(id, issuer, pinned) { PinIds = second ? pins : new Dictionary<string, string>() });
        }

        return new TrustSnapshot(read) { Legacy = !second, StoreId = storeId, Generation = generation };
    }

    private static bool IsObject(JsonElement value, params string[] members) =>
        value.ValueKind == JsonValueKind.Object
        && value.EnumerateObject().Count() == members.Length
        && members.All(name => value.TryGetProperty(name, out _));

    private static string? Text(JsonElement value, string name) =>
        value.GetProperty(name) is { ValueKind: JsonValueKind.String } text ? text.GetString() : null;
}
