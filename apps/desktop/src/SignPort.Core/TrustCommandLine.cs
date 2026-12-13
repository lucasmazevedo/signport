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
        Read issuer, instance id, key ids and thumbprints on the Hub server, not from a web page.
        """;

    public static async Task<int> RunAsync(
        IReadOnlyList<string> arguments, TrustStore store, Func<HttpMessageHandler> transport, TextWriter output, HostLog log)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        if (arguments.Count < 2 || arguments[0] != "trust")
        {
            return ShowUsage(output);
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

    private static int List(TrustStore store, TextWriter output, HostLog log)
    {
        try
        {
            foreach (TrustedInstance instance in store.Load().Instances)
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
