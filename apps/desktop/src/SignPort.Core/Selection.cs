// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core;

public enum SelectionPurpose
{
    /// <summary>ADR-0021: a minimal answer, no certificate material, no Hub proof.</summary>
    Identify,

    /// <summary>ADR-0022: the leaf and the intermediates, under the Hub's selection authorization.</summary>
    Signing,
}

/// <summary>One certificate as the window shows it: no DER and no key, only what the user needs to choose.</summary>
public sealed record SelectionOffer(string Sha256, string Holder, DateTime NotAfter, string KeyAlgorithm)
{
    public override string ToString() => nameof(SelectionOffer);
}

/// <summary>What the user is asked: the requesting origin, the installation the host trusts, and the offers.</summary>
public sealed record SelectionRequest(
    SelectionPurpose Purpose,
    string Origin,
    string Issuer,
    string? DocumentTitle,
    TimeSpan Lifetime,
    IReadOnlyList<SelectionOffer> Offers)
{
    public override string ToString() => nameof(SelectionRequest);
}

public interface ISelectionPrompt
{
    /// <summary>
    /// The fingerprint of the certificate the user chose, or null for cancel, close, expiry, disconnection or a failure of the
    /// window. Nothing is ever chosen by default and nothing is retried.
    /// </summary>
    string? Choose(SelectionRequest request, CancellationToken cancel);
}

/// <summary>The text of the selection window in Brazilian Portuguese, built here so that it is tested without a window.</summary>
public static class SelectionText
{
    /// <summary>Distinct from the signing consent and the trust removal windows, so the three are never confused.</summary>
    public const string Title = "SignPort — escolher certificado digital";

    public const string ChooseLabel = "Escolher este certificado";

    public const string CancelLabel = "Cancelar";

    public const string NotSigning = "Esta escolha não assina nada. A assinatura pede outra confirmação, separada.";

    public const string OffersName = "Certificados disponíveis";

    public static string Question(SelectionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Purpose == SelectionPurpose.Signing
            ? "Escolher o certificado para preparar a assinatura"
            : "Escolher um certificado para se identificar";
    }

    /// <summary>What will be disclosed, said plainly and with the real recipient.</summary>
    public static string Disclosure(SelectionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        string site = ConsentText.Visible(request.Origin);
        return request.Purpose == SelectionPurpose.Signing
            ? $"O site {site} (a página e o servidor dela) receberá o seu certificado completo, que contém o seu nome e o seu CPF ou CNPJ, para preparar a assinatura. "
              + "Ele não recebe a sua chave privada nem a sua senha."
            : $"O site {site} receberá apenas o tipo do certificado, a data de validade e o número do documento parcialmente oculto. "
              + "Ele não recebe o seu nome, o certificado em si, a sua chave privada nem a sua senha.";
    }

    public static IReadOnlyList<ConsentLine> Lines(SelectionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var lines = new List<ConsentLine>
        {
            new("Site solicitante", ConsentText.Visible(request.Origin)),
            new("Instalação confiada neste computador", ConsentText.Visible(request.Issuer)),
        };
        if (request.Purpose == SelectionPurpose.Signing && request.DocumentTitle is not null)
        {
            lines.Add(new("Documento (informado pela instalação)", "«" + ConsentText.Visible(request.DocumentTitle) + "»"));
        }

        return lines;
    }

    public static string Offer(SelectionOffer offer)
    {
        ArgumentNullException.ThrowIfNull(offer);
        return string.Create(CultureInfo.InvariantCulture, $"{ConsentText.Visible(offer.Holder)} — válido até {offer.NotAfter:dd/MM/yyyy}");
    }
}

/// <summary>What the disclosure gate decided.</summary>
public enum DisclosureDecision
{
    Disclose,
    Refused,
    Expired,
    Failed,
    Cancelled,
}

/// <summary>
/// The disclosure gate (ADR-0021, ADR-0022 point 7), separate from the signing release gate and changing nothing in it. It takes the
/// writer lock of the store, reads the pair and decides while the lock is held: the record the operation started under must still
/// be there with the same store, keys and pins, the authorization must not be over (strictly: at <c>exp</c> and after it nothing is
/// released) and the request must not be cancelled. The lock is held for that read only, never during the window, an enumeration,
/// hardware, a PIN, the network or the output write, and never at all by the caller afterwards.
/// </summary>
public sealed class DisclosureGate(TrustStore store, TimeProvider time, TimeSpan? deadline = null, Action<TrustSnapshot>? underLock = null)
{
    public DisclosureDecision Decide(TrustRecordBinding binding, long? expiresUnix, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (cancel.IsCancellationRequested)
        {
            return DisclosureDecision.Cancelled;
        }

        bool expired = false;
        try
        {
            bool holds = store.Authorize(
                snapshot =>
                {
                    underLock?.Invoke(snapshot);
                    if (expiresUnix is { } limit && time.GetUtcNow().ToUnixTimeSeconds() >= limit)
                    {
                        expired = true;
                        return false;
                    }

                    return binding.Holds(snapshot);
                },
                deadline ?? TrustReleaseGate.Deadline,
                cancel);
            return holds ? DisclosureDecision.Disclose : expired ? DisclosureDecision.Expired : DisclosureDecision.Refused;
        }
        catch (OperationCanceledException)
        {
            return DisclosureDecision.Cancelled;
        }
        catch (TrustStoreException)
        {
            return DisclosureDecision.Failed;
        }
    }
}

/// <summary>A selection request as the host got it, after the request validator accepted its shape.</summary>
public sealed record SelectionCommand(SelectionPurpose Purpose, string Origin, string? Authorization)
{
    public override string ToString() => nameof(SelectionCommand);
}

/// <summary>A failure code (and nothing was disclosed), or the result object of the closed schema.</summary>
public sealed record SelectionOutcome(string? Code, string? ResultJson)
{
    public bool Succeeded => Code is null;

    public override string ToString() => nameof(SelectionOutcome);
}

/// <summary>The two result objects of selectCertificate, written exactly as the closed schemas define them.</summary>
public static class SelectionResults
{
    public static string Identify(Guid selectionId, SelectableCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Write(writer =>
        {
            writer.WriteString("selectionId", selectionId.ToString("D", CultureInfo.InvariantCulture));
            writer.WriteString("keyAlgorithm", certificate.KeyAlgorithm);
            writer.WriteString("expiresOn", certificate.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
            writer.WriteString("label", certificate.DocumentLabel);
        });
    }

    public static string Signing(Guid selectionId, SelectableCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Write(writer =>
        {
            writer.WriteString("selectionId", selectionId.ToString("D", CultureInfo.InvariantCulture));
            writer.WriteBase64String("certificateDerB64", certificate.Der);
            writer.WriteStartArray("chainDerB64");
            foreach (byte[] intermediate in certificate.Intermediates)
            {
                writer.WriteBase64StringValue(intermediate);
            }

            writer.WriteEndArray();
        });
    }

    private static string Write(Action<Utf8JsonWriter> members)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            members(writer);
            writer.WriteEndObject();
        }

        return System.Text.Encoding.UTF8.GetString(stream.ToArray());
    }
}

/// <summary>
/// The isolated selection service (ADR-0021, ADR-0022 stage 3). NOT reachable from the production dispatcher: nothing constructs it
/// outside tests until a separate authorization wires it. It enumerates public certificate data only (no key is opened, no PIN
/// is asked, nothing is signed), shows one native window under the signing turn, applies the disclosure gate and writes a result
/// only after the gate. A selection does not authorize a signature and does not establish that the user holds the key.
/// </summary>
public sealed class SelectionService(
    TrustStore store,
    ISelectionProvider provider,
    ISelectionPrompt prompt,
    OperationTurn turn,
    HostLog log,
    TimeProvider? clock = null,
    Action? beforeGate = null,
    Action<TrustSnapshot>? underLock = null,
    TimeSpan? turnWait = null)
{
    /// <summary>The window never outlives this (ADR-0022), nor the authorization.</summary>
    public static readonly TimeSpan WindowLifetime = TimeSpan.FromSeconds(120);

    /// <summary>How long another window of the session is waited for; after it the request is refused (INTERNAL_ERROR, which a UI must not read as "busy").</summary>
    public static readonly TimeSpan TurnWait = TimeSpan.FromSeconds(5);

    private readonly TimeProvider time = clock ?? TimeProvider.System;

    public SelectionOutcome Select(SelectionCommand command, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (cancel.IsCancellationRequested)
        {
            return Done(ErrorCodes.NativeDisconnected);
        }

        TrustSnapshot snapshot;
        try
        {
            snapshot = store.Load();
        }
        catch (TrustStoreException exception)
        {
            log.Write(HostEvent.TrustStoreRejected, ErrorCodes.InstanceUntrusted, exception: exception);
            return Done(ErrorCodes.InternalError);
        }

        // The snapshot that verifies is the one the gate compares against: no second read decides who is trusted.
        if (snapshot.Legacy || snapshot.StoreId is null)
        {
            return Done(ErrorCodes.InstanceUntrusted);
        }

        long now = time.GetUtcNow().ToUnixTimeSeconds();
        TrustedInstance record;
        string? title = null;
        long? expires = null;
        TimeSpan lifetime = WindowLifetime;
        if (command.Purpose == SelectionPurpose.Signing)
        {
            if (command.Authorization is null)
            {
                return Done(ErrorCodes.InvalidMessage);
            }

            SelectionVerification verified = SelectionAuthorizationVerifier.Verify(
                command.Origin, command.Authorization, snapshot, now, SelectionVerificationPolicy.Default);
            if (!verified.Succeeded)
            {
                return Done(verified.Code!);
            }

            record = verified.Instance!;
            title = verified.Claims!.DocumentTitle;
            expires = verified.Claims.Expires;
            TimeSpan left = TimeSpan.FromSeconds(verified.Claims.Expires - now);
            lifetime = left < WindowLifetime ? left : WindowLifetime;
        }
        else
        {
            TrustedInstance[] matches = [.. snapshot.Instances.Where(i => string.Equals(i.Issuer, command.Origin, StringComparison.Ordinal))];
            if (matches.Length != 1)
            {
                return Done(matches.Length == 0 ? ErrorCodes.InstanceUntrusted : ErrorCodes.InternalError);
            }

            record = matches[0];
        }

        TrustRecordBinding? binding = TrustRecordBinding.Of(snapshot, record);
        if (binding is null)
        {
            return Done(ErrorCodes.InstanceUntrusted);
        }

        using IDisposable? held = turn(turnWait ?? TurnWait, cancel);
        if (held is null)
        {
            return Done(cancel.IsCancellationRequested ? ErrorCodes.NativeDisconnected : ErrorCodes.InternalError);
        }

        IReadOnlyList<SelectableCertificate> offers;
        try
        {
            offers = [.. provider.Eligible().Where(c => command.Purpose == SelectionPurpose.Identify || c.KeyAlgorithm == "RSA")];
        }
#pragma warning disable CA1031 // A provider that fails offers nothing and discloses nothing.
        catch (Exception exception) when (exception is not OperationCanceledException)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Selection, ErrorCodes.InternalError, exception: exception);
            return Done(ErrorCodes.InternalError);
        }

        if (offers.Count == 0)
        {
            return Done(ErrorCodes.CertificateNotFound);
        }

        var request = new SelectionRequest(
            command.Purpose,
            command.Origin,
            record.Issuer,
            title,
            lifetime,
            [.. offers.Select(o => new SelectionOffer(o.Sha256, o.Holder, o.NotAfter, o.KeyAlgorithm))]);
        string? chosen;
        try
        {
            chosen = prompt.Choose(request, cancel);
        }
#pragma warning disable CA1031 // A window that fails is a refusal, never a choice.
        catch (Exception exception) when (exception is not OperationCanceledException)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Selection, ErrorCodes.InternalError, exception: exception);
            return Done(ErrorCodes.InternalError);
        }

        if (chosen is null)
        {
            return Done(cancel.IsCancellationRequested ? ErrorCodes.NativeDisconnected : ErrorCodes.ConsentDeclined);
        }

        SelectableCertificate? selected = offers.FirstOrDefault(o => string.Equals(o.Sha256, chosen, StringComparison.Ordinal));
        if (selected is null)
        {
            // The window answered with something that was never offered: nothing is disclosed.
            return Done(ErrorCodes.InternalError);
        }

        beforeGate?.Invoke();
        var gate = new DisclosureGate(store, time, underLock: underLock);
        DisclosureDecision decision = gate.Decide(binding, expires, cancel);
        switch (decision)
        {
            case DisclosureDecision.Disclose:
                break;
            case DisclosureDecision.Refused:
                return Done(ErrorCodes.InstanceUntrusted);
            case DisclosureDecision.Expired:
                return Done(ErrorCodes.AuthorizationExpired);
            case DisclosureDecision.Cancelled:
                return Done(ErrorCodes.NativeDisconnected);
            default:
                return Done(ErrorCodes.InternalError);
        }

        // The lock was released inside the gate; the result is built and returned with no lock held.
        Guid id = Guid.CreateVersion7();
        string json = command.Purpose == SelectionPurpose.Signing ? SelectionResults.Signing(id, selected) : SelectionResults.Identify(id, selected);
        log.Write(HostEvent.Selection, "OK");
        return new SelectionOutcome(null, json);
    }

    private SelectionOutcome Done(string code)
    {
        log.Write(HostEvent.Selection, code);
        return new SelectionOutcome(code, null);
    }
}
