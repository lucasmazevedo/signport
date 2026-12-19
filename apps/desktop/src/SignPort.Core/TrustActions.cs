// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>What the user is asked to confirm: the stored record, never what a request said about it.</summary>
public sealed record TrustRemovalRequest(TrustedInstance Installation)
{
    public override string ToString() => nameof(TrustRemovalRequest);
}

public interface ITrustRemovalPrompt
{
    /// <summary>True only for an explicit confirmation; cancel, close, expiry, disconnection and failure are false.</summary>
    bool Confirm(TrustRemovalRequest request, CancellationToken cancel);
}

/// <summary>The answer to getTrustStatus: a failure code, or whether the issuer is trusted and its instance id.</summary>
public sealed record TrustStatus(string? Code, string? InstanceId)
{
    public bool Trusted => Code is null && InstanceId is not null;
}

/// <summary>
/// The two trust actions a browser-launched host may perform (plan P3 §6.2, ADR-0018 decision 6): read whether one
/// issuer is trusted, and remove one whole trusted installation after a native confirmation. Browser mode can
/// only reduce trust: this type reads and shrinks the store and can do nothing else. It holds no provisioner, no
/// HTTP transport and no way to add a record or a key; the command-line verbs stay out of a browser launch.
/// </summary>
public sealed class TrustActions(TrustStore store, ITrustRemovalPrompt prompt, HostLog log)
{
    /// <summary>
    /// Whether the issuer is trusted, by ordinal equality with a stored issuer. Discloses the instance id only;
    /// an unreadable or inconsistent store is a failure, never "not trusted".
    /// </summary>
    public TrustStatus Status(string issuer)
    {
        try
        {
            TrustedInstance[] matches = [.. store.Load().Instances.Where(i => string.Equals(i.Issuer, issuer, StringComparison.Ordinal))];
            TrustStatus status = matches.Length switch
            {
                0 => new TrustStatus(null, null),
                1 => new TrustStatus(null, matches[0].InstanceId),
                // A consistent store holds each issuer once; anything else is not answered.
                _ => new TrustStatus(ErrorCodes.InternalError, null),
            };
            log.Write(HostEvent.TrustStatus, status.Code ?? "OK");
            return status;
        }
        catch (TrustStoreException exception)
        {
            log.Write(HostEvent.TrustStatus, "STORE_REJECTED", exception: exception);
            return new TrustStatus(ErrorCodes.InternalError, null);
        }
    }

    /// <summary>
    /// Removes the record that matches BOTH issuer and instance id, after the user confirmed exactly that stored
    /// record. Null when it was removed; otherwise the failure code, and nothing changed. No lock is held while
    /// the window is open; under the writer lock the whole displayed record is matched again and the change is
    /// abandoned if it differs. This does not wait for, or take, the signing turn.
    /// </summary>
    public string? Remove(string issuer, string instanceId, CancellationToken cancel)
    {
        TrustedInstance shown;
        try
        {
            TrustedInstance[] matches = [.. store.Load().Instances.Where(i => Same(i, issuer, instanceId))];
            if (matches.Length != 1)
            {
                return Audit(ErrorCodes.InstanceUntrusted);
            }

            shown = matches[0];
        }
        catch (TrustStoreException exception)
        {
            return Audit(ErrorCodes.InternalError, exception);
        }

        if (cancel.IsCancellationRequested)
        {
            return Audit(ErrorCodes.NativeDisconnected);
        }

        bool confirmed = prompt.Confirm(new TrustRemovalRequest(shown), cancel);
        if (!confirmed)
        {
            return Audit(cancel.IsCancellationRequested ? ErrorCodes.NativeDisconnected : ErrorCodes.ConsentDeclined);
        }

        try
        {
            store.Update(snapshot =>
            {
                // A connection that ended after the confirmation, up to this point under the lock, prevents the change.
                if (cancel.IsCancellationRequested)
                {
                    throw new Abandoned(ErrorCodes.NativeDisconnected);
                }

                TrustedInstance[] current = [.. snapshot.Instances.Where(i => Same(i, shown.Issuer, shown.InstanceId))];
                if (current.Length != 1 || !SameKeys(current[0], shown))
                {
                    throw new Abandoned(ErrorCodes.InstanceUntrusted);
                }

                return new TrustSnapshot([.. snapshot.Instances.Where(i => !ReferenceEquals(i, current[0]))]);
            });
        }
        catch (Abandoned abandoned)
        {
            return Audit(abandoned.Code);
        }
        catch (Exception exception) when (exception is TrustStoreException or IOException or UnauthorizedAccessException)
        {
            return Audit(ErrorCodes.InternalError, exception);
        }

        Audit(null);
        return null;
    }

    private static bool Same(TrustedInstance instance, string issuer, string instanceId) =>
        string.Equals(instance.Issuer, issuer, StringComparison.Ordinal)
        && string.Equals(instance.InstanceId, instanceId, StringComparison.Ordinal);

    /// <summary>The same pinned keys, in any order: key id and both coordinates.</summary>
    private static bool SameKeys(TrustedInstance current, TrustedInstance shown) =>
        current.Keys.Count == shown.Keys.Count
        && SamePins(current, shown)
        && current.Keys.All(key => shown.Keys.Any(other =>
            string.Equals(key.Kid, other.Kid, StringComparison.Ordinal)
            && string.Equals(key.X, other.X, StringComparison.Ordinal)
            && string.Equals(key.Y, other.Y, StringComparison.Ordinal)));

    /// <summary>
    /// Format 2: the pins are part of the record the user confirmed. An installation removed and enrolled again while
    /// the window was open has other pins and is left alone, whatever its keys. Format 1 has none, and they compare equal.
    /// </summary>
    private static bool SamePins(TrustedInstance current, TrustedInstance shown) =>
        current.Keys.All(key => current.PinIdOf(key.Kid) == shown.PinIdOf(key.Kid));

    /// <summary>Event and result code only: no issuer, instance id or key reaches the log.</summary>
    private string? Audit(string? code, Exception? exception = null)
    {
        log.Write(HostEvent.TrustRemoval, code ?? "OK", exception: exception);
        return code;
    }

#pragma warning disable CA1032, CA1064 // Private control flow: abandons an update with a fixed code.
    private sealed class Abandoned(string code) : Exception
    {
        public string Code { get; } = code;
    }
#pragma warning restore CA1032, CA1064
}

/// <summary>The text of the removal window, built here so that it is tested without one.</summary>
public static class TrustRemovalText
{
    /// <summary>Distinct from the signing consent title, so the two windows are never confused.</summary>
    public const string Title = "SignPort — remover instalação confiada";

    public const string Question = "Remover a confiança nesta instalação?";

    public const string Effect =
        "Este computador deixará de aceitar autorizações de assinatura desta instalação. "
        + "Assinaturas já entregues não são desfeitas. Para voltar a confiar nela, o operador "
        + "precisa cadastrá-la de novo pela linha de comando.";

    public const string ConfirmLabel = "Remover";

    public const string CancelLabel = "Cancelar";

    /// <summary>Lines taken from the stored record only: issuer, instance id and how many keys are pinned.</summary>
    public static IReadOnlyList<ConsentLine> Lines(TrustRemovalRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        TrustedInstance stored = request.Installation;
        return
        [
            new("Endereço fixado (issuer)", ConsentText.Visible(stored.Issuer)),
            new("Identificador", ConsentText.Visible(stored.InstanceId)),
            new("Chaves fixadas", stored.Keys.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)),
        ];
    }
}
