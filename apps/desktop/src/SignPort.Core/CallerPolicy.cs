// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.RegularExpressions;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>
/// Which extensions may start the host. The list is local configuration; no build embeds an id and the
/// default, including a missing or unreadable file, is to deny every caller.
/// </summary>
public sealed partial class CallerPolicy
{
    private const int MaxConfigurationBytes = 16_384;
    private const int MaxExtensions = 16;
    private readonly HashSet<string> origins;

    private CallerPolicy(IEnumerable<string> extensionIds) =>
        origins = new HashSet<string>(extensionIds.Select(id => $"chrome-extension://{id}/"), StringComparer.Ordinal);

    public static CallerPolicy DenyAll { get; } = new([]);

    /// <summary>
    /// The browser passes the caller origin first and, on Windows, "--parent-window=&lt;handle&gt;".
    /// Exactly that shape is accepted.
    /// </summary>
    public bool Allows(IReadOnlyList<string> arguments) =>
        arguments.Count is 1 or 2
        && origins.Contains(arguments[0])
        && (arguments.Count == 1 || ParentWindow().IsMatch(arguments[1]));

    /// <summary>True when the process was started by a browser, so command-line verbs must not exist.</summary>
    public static bool IsBrowserLaunch(IReadOnlyList<string> arguments) =>
        arguments.Any(argument => argument.StartsWith("chrome-extension:", StringComparison.OrdinalIgnoreCase)
            || argument.StartsWith("--parent-window", StringComparison.Ordinal));

    public static CallerPolicy Load(string path, HostLog log)
    {
        // A relative path would follow the working directory, which the caller chooses.
        if (!Path.IsPathFullyQualified(path))
        {
            log.Write(HostEvent.ConfigurationRejected, "DENY_ALL");
            return DenyAll;
        }

        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var content = new byte[MaxConfigurationBytes + 1];
            int length = file.ReadAtLeast(content, content.Length, throwOnEndOfStream: false);
            if (length <= MaxConfigurationBytes && TryParse(content.AsMemory(0, length), out CallerPolicy? policy))
            {
                return policy!;
            }

            log.Write(HostEvent.ConfigurationRejected, "DENY_ALL");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            log.Write(HostEvent.ConfigurationRejected, "DENY_ALL", exception: exception);
        }

        return DenyAll;
    }

    private static bool TryParse(ReadOnlyMemory<byte> content, out CallerPolicy? policy)
    {
        policy = null;
        if (!StrictJson.TryParse(content, maxDepth: 4, out JsonElement root) || root.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var ids = new List<string>();
        bool listed = false;
        foreach (JsonProperty member in root.EnumerateObject())
        {
            if (member.Name == "development" && member.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                continue;
            }

            if (member.Name != "allowedExtensionIds" || member.Value.ValueKind != JsonValueKind.Array
                || member.Value.GetArrayLength() > MaxExtensions)
            {
                return false;
            }

            listed = true;
            foreach (JsonElement id in member.Value.EnumerateArray())
            {
                if (id.ValueKind != JsonValueKind.String || !ExtensionId().IsMatch(id.GetString()!))
                {
                    return false;
                }

                ids.Add(id.GetString()!);
            }
        }

        policy = listed ? new CallerPolicy(ids) : null;
        return listed;
    }

    [GeneratedRegex(@"^[a-p]{32}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ExtensionId();

    [GeneratedRegex(@"^--parent-window=[0-9]{1,20}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ParentWindow();
}
