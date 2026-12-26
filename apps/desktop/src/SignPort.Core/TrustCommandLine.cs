// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Security;

namespace SignPort.Core;

/// <summary>
/// The provisioning verbs of command-line mode. A process started by a browser never reaches them.
/// Output holds public identifiers and fixed texts only.
/// </summary>
public static class TrustCommandLine
{
    public const int Ok = 0;
    public const int Failed = 1;
    public const int Usage = 64;

    private const string Help = """
        trust add        --issuer <https origin> --instance-id <uuid> --key <kid>=<thumbprint> [--key ...]
        trust add-key    --instance-id <uuid> --key <kid>=<thumbprint> [--key ...]
        trust remove     --instance-id <uuid>
        trust remove-key --instance-id <uuid> --key <kid>
        trust list
        trust migrate    [--wait <seconds>]
        trust recover    --confirm
        Read issuer, instance id, key ids and thumbprints on the Hub server, not from a web page.
        """;

    /// <summary>Default and longest time <c>trust migrate</c> waits for the signing turn.</summary>
    private const int DefaultWaitSeconds = 30;
    private const int MaxWaitSeconds = 600;

    /// <param name="turn">The signing turn of the session, which <c>trust migrate</c> takes before the store lock; null in tests that have none.</param>
    public static async Task<int> RunAsync(
        IReadOnlyList<string> arguments, TrustStore store, Func<HttpMessageHandler> transport, TextWriter output, HostLog log, OperationTurn? turn = null)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        if (arguments.Count < 2 || arguments[0] != "trust")
        {
            return ShowUsage(output);
        }

        if (arguments[1] == "migrate")
        {
            return Migrate(arguments, store, turn, output, log);
        }

        if (arguments[1] == "recover")
        {
            return Recover(arguments, store, output, log);
        }

        var options = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        for (int i = 2; i < arguments.Count; i += 2)
        {
            if (i + 1 >= arguments.Count || arguments[i] is not ("--issuer" or "--instance-id" or "--key"))
            {
                return ShowUsage(output);
            }

            if (!options.TryGetValue(arguments[i], out List<string>? values))
            {
                options[arguments[i]] = values = [];
            }

            values.Add(arguments[i + 1]);
        }

        string? Single(string name) => options.TryGetValue(name, out List<string>? v) && v.Count == 1 ? v[0] : null;
        bool Only(params string[] names) => options.Count == names.Length && names.All(options.ContainsKey);

        var provisioner = new TrustProvisioner(store, transport);
        ProvisionResult result;
        switch (arguments[1])
        {
            case "add" when Only("--issuer", "--instance-id", "--key") && Single("--issuer") is { } issuer && Single("--instance-id") is { } id:
                if (Pins(options["--key"]) is not { } added)
                {
                    return ShowUsage(output);
                }

                result = await provisioner.AddAsync(issuer, id, added).ConfigureAwait(false);
                break;
            case "add-key" when Only("--instance-id", "--key") && Single("--instance-id") is { } id:
                if (Pins(options["--key"]) is not { } extra)
                {
                    return ShowUsage(output);
                }

                result = await provisioner.AddKeysAsync(id, extra).ConfigureAwait(false);
                break;
            case "remove" when Only("--instance-id") && Single("--instance-id") is { } id:
                result = provisioner.Remove(id);
                break;
            case "remove-key" when Only("--instance-id", "--key") && Single("--instance-id") is { } id && Single("--key") is { } kid:
                result = provisioner.Remove(id, kid);
                break;
            case "list" when options.Count == 0:
                return List(store, output, log);
            default:
                return ShowUsage(output);
        }

        log.Write(HostEvent.Provisioning, Code(result.Status), exception: result.Failure);
        output.WriteLine(Text(result.Status));
        if (result.Failure is TrustStoreException { Problem: TrustStoreProblem.Rollback or TrustStoreProblem.Unsafe } mismatch)
        {
            output.WriteLine(StoreHint(mismatch));
        }

        return result.Status == ProvisionStatus.Done ? Ok : Failed;
    }

    private static Dictionary<string, string>? Pins(List<string> values)
    {
        var pins = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string value in values)
        {
            int separator = value.IndexOf('=', StringComparison.Ordinal);
            if (separator < 1 || !pins.TryAdd(value[..separator], value[(separator + 1)..]))
            {
                return null;
            }
        }

        return pins;
    }

    /// <summary>
    /// Format 1 to format 2 (ADR-0019). The signing turn is taken first, then the store lock, so that no operation of this
    /// logon session is between consent and its result while the store changes. If the turn is not obtained in time,
    /// nothing is changed. The turn is per logon session and covers neither another session of this user nor the moment a
    /// result is handed to the browser; the messages say so.
    /// </summary>
    private static int Migrate(IReadOnlyList<string> arguments, TrustStore store, OperationTurn? turn, TextWriter output, HostLog log)
    {
        int wait = DefaultWaitSeconds;
        bool valid = arguments.Count == 2
            || (arguments.Count == 4 && arguments[2] == "--wait"
                && int.TryParse(arguments[3], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out wait)
                && wait is >= 1 and <= MaxWaitSeconds);
        if (!valid)
        {
            return ShowUsage(output);
        }

        using IDisposable? held = turn is null ? new NoTurn() : turn(TimeSpan.FromSeconds(wait), CancellationToken.None);
        if (held is null)
        {
            log.Write(HostEvent.TrustMigration, "TURN_BUSY");
            output.WriteLine("A signing operation of this session is in progress. Nothing was changed. Close the browser sessions that use SignPort, or retry with a longer --wait.");
            return Failed;
        }

        try
        {
            MigrationOutcome outcome = store.Migrate();
            log.Write(HostEvent.TrustMigration, outcome switch
            {
                MigrationOutcome.Migrated => "OK",
                MigrationOutcome.Completed => "COMPLETED",
                MigrationOutcome.AlreadyCurrent => "CURRENT",
                _ => "NOTHING",
            });
            output.WriteLine(outcome switch
            {
                MigrationOutcome.NothingToMigrate => "There is no trust store: nothing to migrate.",
                MigrationOutcome.AlreadyCurrent => "The trust store is already format 2.",
                MigrationOutcome.Completed => "An interrupted migration was completed. " + MigrationNotice,
                _ => "The trust store is now format 2. " + MigrationNotice,
            });
            return Ok;
        }
        catch (TrustStoreException exception)
        {
            // Every check that throws this one runs before the first write.
            log.Write(HostEvent.TrustMigration, "STORE_REJECTED", exception: exception);
            output.WriteLine("The trust store could not be migrated and was not changed. " + StoreHint(exception));
            return Failed;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A file may have been written before the failure: say so, and say what finishes the job.
            log.Write(HostEvent.TrustMigration, "INTERRUPTED", exception: exception);
            output.WriteLine("The migration did not complete and the trust store may be partly migrated. Run trust migrate again.");
            return Failed;
        }
    }

    private const string MigrationNotice =
        "A host built before format 2 that is already past its second trust check can still finish and deliver a signature: "
        + "the signing-start limit (about 345 s) does not bound completion or delivery. The signing turn covers this logon session only, "
        + "not another session of this user and not the moment a result is handed to the browser. Close browser sessions that use the old host.";

    /// <summary>An empty store, never a restored one (ADR-0019): the operator enrolls again.</summary>
    private static int Recover(IReadOnlyList<string> arguments, TrustStore store, TextWriter output, HostLog log)
    {
        if (arguments is not [_, _, "--confirm"])
        {
            output.WriteLine("trust recover DELETES the trust store and its anchor and starts again with an empty one; every installation must be enrolled again. Nothing was changed. Repeat with --confirm.");
            return Usage;
        }

        try
        {
            store.Recover();
            log.Write(HostEvent.TrustRecovery, "OK");
            output.WriteLine("The trust store was replaced by an empty one. Nothing was restored. Enroll each installation again with trust add.");
            return Ok;
        }
        catch (Exception exception) when (exception is TrustStoreException or IOException or UnauthorizedAccessException)
        {
            log.Write(HostEvent.TrustRecovery, "STORE_REJECTED", exception: exception);
            output.WriteLine("The trust store could not be replaced. " + StoreHint(exception));
            return Failed;
        }
    }

    private static string StoreHint(Exception exception) => (exception as TrustStoreException)?.Problem switch
    {
        TrustStoreProblem.Rollback => "The store and its anchor do not match (a restored, replaced or half-written store). Run trust recover --confirm to start again with an empty store.",
        TrustStoreProblem.Unsafe => "Inconsistency, possible tampering: the trust directory or one of its files is a link, or is not restricted to the current user (a store made by an earlier version is not). Nothing in it is used. If the access list or a link inside the data directory is the cause, check it, then run trust recover --confirm and enroll each installation again. A profile reached through a junction or another reparse point (for example FSLogix, VDI or a relocated profile) is not supported: trust recover refuses it too, and such a link must not be removed.",
        _ => "Inspect trust.json.",
    };

    private sealed class NoTurn : IDisposable
    {
        public void Dispose()
        {
        }
    }

    private static int List(TrustStore store, TextWriter output, HostLog log)
    {
        try
        {
            TrustSnapshot snapshot = store.Load();
            if (snapshot.Legacy)
            {
                output.WriteLine("Format 1 (legacy): nothing can be signed under it. Run trust migrate.");
            }

            foreach (TrustedInstance instance in snapshot.Instances)
            {
                output.WriteLine($"{instance.InstanceId} {instance.Issuer}");
                foreach (var key in instance.Keys)
                {
                    output.WriteLine($"  {key.Kid} {Es256.Thumbprint(key)}");
                }
            }

            return Ok;
        }
        catch (TrustStoreException exception)
        {
            log.Write(HostEvent.TrustStoreRejected, "STORE_REJECTED", exception: exception);
            output.WriteLine(Text(ProvisionStatus.StoreRejected));
            if (exception.Problem is TrustStoreProblem.Unsafe)
            {
                output.WriteLine(StoreHint(exception));
            }

            return Failed;
        }
    }

    private static int ShowUsage(TextWriter output)
    {
        output.WriteLine(Help);
        return Usage;
    }

    private static string Code(ProvisionStatus status) => status switch
    {
        ProvisionStatus.Done => "OK",
        ProvisionStatus.InvalidArgument => "INVALID_ARGUMENT",
        ProvisionStatus.FetchFailed => "FETCH_FAILED",
        ProvisionStatus.IdentityMismatch => "IDENTITY_MISMATCH",
        ProvisionStatus.KeyMismatch => "KEY_MISMATCH",
        ProvisionStatus.Conflict => "CONFLICT",
        ProvisionStatus.NotFound => "NOT_FOUND",
        _ => "STORE_REJECTED",
    };

    private static string Text(ProvisionStatus status) => status switch
    {
        ProvisionStatus.Done => "Done.",
        ProvisionStatus.InvalidArgument => "An argument is not valid. Nothing was changed.",
        ProvisionStatus.FetchFailed => "The installation could not be read over HTTPS. Nothing was changed.",
        ProvisionStatus.IdentityMismatch => "The installation identity differs from what you supplied. Nothing was changed.",
        ProvisionStatus.KeyMismatch => "A key does not match the supplied id and thumbprint. Nothing was changed.",
        ProvisionStatus.Conflict => "The installation, issuer or key id is already trusted. Remove it first. Nothing was changed.",
        ProvisionStatus.NotFound => "No such trusted installation or key. Nothing was changed.",
        _ => "The trust store is unreadable or inconsistent. Nothing was changed; inspect trust.json.",
    };
}
