#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Targeted mutations of the security decisions of P2 D2 to D5 and of P3-D2 (trust actions, protocol 2). Each mutant must compile and make its test
class fail. Run from apps/desktop with the SDK environment of eng/env.sh; the sources are restored
after each mutant. Usage: python3 -I eng/mutate.py [--check]  (--check only verifies the anchors)."""
import pathlib
import subprocess
import sys

VERIFIER = "src/SignPort.Security/AuthorizationVerifier.cs"
STORE = "src/SignPort.Security/TrustStore.cs"
SELVER = "src/SignPort.Security/SelectionAuthorizationVerifier.cs"
SELSCH = "src/SignPort.Contracts/SelectionAuthorization.cs"
SELCORE = "src/SignPort.Core/Selection.cs"
SELGATE = "src/SignPort.Core/DisclosureGate.cs"
SELBIND = "src/SignPort.Security/TrustRecordBinding.cs"
SELCRYPTO = "src/SignPort.Cryptography/SelectionCertificates.cs"
PROVISIONER = "src/SignPort.Security/TrustProvisioner.cs"
PLACE = "src/SignPort.Security/TrustDirectory.cs"
PIPELINE = "src/SignPort.Core/SigningPipeline.cs"
CONSUME = "src/SignPort.Security/HttpConsumeClient.cs"
CONSENT = "src/SignPort.Core/Consent.cs"
TEXT = "src/SignPort.Cryptography/CertificateText.cs"
CATALOG = "src/SignPort.Cryptography/CertificateCatalog.cs"
PKCS11 = "src/SignPort.Cryptography/Pkcs11Keys.cs"
MODULES = "src/SignPort.Cryptography/Pkcs11Modules.cs"
COMMAND = "src/SignPort.Core/TrustCommandLine.cs"
TRUST = "src/SignPort.Core/TrustActions.cs"
DISPATCHER = "src/SignPort.Core/Dispatcher.cs"
VALIDATOR1 = "src/SignPort.Contracts/RequestValidator.cs"
VALIDATOR2 = "src/SignPort.Contracts/RequestValidator2.cs"
SESSION = "src/SignPort.Core/HostSession.cs"

# (name, file, original, mutant, test class)
MUTANTS = [
    ("ambiguous kid accepted", VERIFIER, "if (matches.Count != 1)", "if (matches.Count == 0)", "VerifierTests"),
    ("signature ignored", VERIFIER, "Encoding.ASCII.GetBytes($\"{segments[0]}.{segments[1]}\"), signature))",
     "Encoding.ASCII.GetBytes($\"{segments[0]}.{segments[1]}\"), signature) && signature.Length == 0)", "VerifierTests"),
    ("issuer not pinned", VERIFIER, "claims!.Issuer != instance.Issuer || ", "claims!.Issuer.Length == 0 || ", "VerifierTests"),
    ("instance not pinned", VERIFIER, " || claims.InstanceId != instance.InstanceId", "", "VerifierTests"),
    ("lifetime unbounded", VERIFIER, "claims.Expires - claims.IssuedAt > policy.MaxLifetimeSeconds", "claims.Expires < 0", "VerifierTests"),
    ("expiry inclusive", VERIFIER, "now - policy.ClockSkewSeconds >= claims.Expires", "now - policy.ClockSkewSeconds > claims.Expires", "VerifierTests"),
    ("not-before ignored", VERIFIER, "now + policy.ClockSkewSeconds < claims.NotBefore || ", "", "VerifierTests"),
    ("origin ignored", VERIFIER, "if (claims.Origin != command.Origin)", "if (claims.Origin.Length == 0)", "VerifierTests"),
    ("attempt unbound", VERIFIER, "command.AttemptId != claims.AttemptId", "command.AttemptId.Length == 0", "VerifierTests"),
    ("digest unbound", VERIFIER, "command.SignedAttributesDigestB64 != claims.SignedAttributesDigestB64", "command.SignedAttributesDigestB64.Length == 0", "VerifierTests"),
    ("certificate unbound", VERIFIER, "command.CertificateSha256 != claims.CertificateSha256", "command.CertificateSha256.Length == 0", "VerifierTests"),
    ("manifest document unchecked", VERIFIER, "|| consent.DocumentSha256 != claims.DocumentSha256", "", "VerifierTests"),
    ("manifest hash unchecked", VERIFIER, "return ConsentHash(consent.Source) == claims.ConsentManifestSha256",
     "return ConsentHash(consent.Source).Length == 64", "VerifierTests"),
    # The re-encode check of Base64UrlStrict is redundant with its alphabet filter and the platform decoder
    # (an equivalent mutant), so the mutation replaces the strict decoder where it decides.
    ("lenient signature decoding", VERIFIER, "byte[]? signature = Base64UrlStrict.Decode(segments[2]);",
     "byte[]? signature = System.Buffers.Text.Base64Url.DecodeFromChars(segments[2]);", "VerifierTests"),
    ("jcs order by culture", "src/SignPort.Security/Jcs.cs", "OrderBy(m => m.Name, StringComparer.Ordinal)", "AsEnumerable()", "CanonicalFormTests"),
    ("thumbprint unchecked on load", STORE, "|| Text(entry, \"thumbprint\") != Es256.Thumbprint(key))", ")", "TrustStoreTests"),
    ("duplicate kid stored", STORE, "|| !kids.Add(key!.Kid)", "|| key is null", "TrustStoreTests"),
    ("write not revalidated", STORE, "Serialize(2, storeId, generation, instances), validate: bytes => Parse(bytes));", "Serialize(2, storeId, generation, instances), validate: null);", "TrustStoreTests"),
    ("pin ignores thumbprint", PROVISIONER, "|| Es256.Thumbprint(candidates[0]) != thumbprint)", ")", "ProvisioningTests"),
    ("identity unchecked", PROVISIONER, "instance!.Issuer != issuer || instance.InstanceId != instanceId || ", "instance is null || ", "ProvisioningTests"),
    ("known kid replaced", PROVISIONER, "|| pinned.Any(k => snapshot.Find(k.Kid).Count > 0)", "", "ProvisioningTests"),
    ("response unbounded", PROVISIONER, "return length <= MaxResponseBytes && ", "return length > 0 && ", "ProvisioningTests"),
    ("consent ignored", PIPELINE, "        if (approval is null)\n",
     "#nullable disable warnings\n        if (approval is null && expires.Year == 0)\n", "PipelineTests"),
    ("no verification after consent", PIPELINE, "Verification current = Verify(requestId, command);", "Verification current = verified;", "PipelineTests"),
    ("consent given another record", PIPELINE, "new ConsentRequest(verified.Instance!,", "new ConsentRequest(trust().Instances[^1],", "PipelineTests"),
    ("unknown outcome consumes", PIPELINE, "_ => ErrorCodes.AuthorizationConsumeFailed,", "_ => null,", "PipelineTests"),
    ("late consume accepted", PIPELINE, "time.GetElapsedTime(asked, answered) > ConsumeDeadline", "asked > answered", "PipelineTests"),
    ("certificate not re-read", PIPELINE, "if (again is null || again.Sha256 != claims.CertificateSha256)", "if (again is null)", "PipelineTests"),
    ("provider fingerprint trusted", PIPELINE, "if (certificate is null || certificate.Sha256 != claims.CertificateSha256)", "if (certificate is null)", "PipelineTests"),
    ("unusable certificate consumed", PIPELINE, "if (unusable is not null)",
     "if (unusable is { Length: 0 })", "PipelineTests"),
    ("failed module retried", PKCS11, "        if (unusable.Contains(path))", "        if (unusable.Count < 0)", "Pkcs11RuleTests"),
    ("digest info altered", PKCS11, "0x05, 0x00, 0x04, 0x20];", "0x05, 0x00, 0x04, 0x21];", "Pkcs11RuleTests"),
    ("module path unrestricted", MODULES, "|| !UnderSystemDirectory(path))", ")", "Pkcs11RuleTests"),
    ("module architecture unchecked", MODULES, "return protectedFile && MatchesProcess(path);",
     "return protectedFile;", "Pkcs11RuleTests"),
    ("protected path not required", PKCS11, "if (!module.SessionAuthenticatedByCaller && !slot.GetTokenInfo().TokenFlags.ProtectedAuthenticationPath)",
     "if (!module.SessionAuthenticatedByCaller && slot is null)", "SoftHsmTests"),
    ("unverified token used", PKCS11, "&& module.VerifiedTokens.Contains(", "|| !module.VerifiedTokens.Contains(", "SoftHsmTests"),
    ("authority listed", PKCS11, "c.Id.Length > 0 && !IsAuthority(c.Der))", "c.Id.Length > 0)", "SoftHsmTests"),
    ("sign flag ignored", PKCS11, "if (!flags[0].GetValueAsBool())", "if (flags.Count == 0)", "SoftHsmTests"),
    ("per-use login ignored", PKCS11, "return !flags[1].CannotBeRead && flags[1].GetValueAsBool()", "return flags.Count == 0", "SoftHsmTests"),
    ("replaced token signed", PKCS11, "|| IdOf(session, certificateSha256) is not { } current || !current.AsSpan().SequenceEqual(id))",
     "|| id.Length == 0)", "SoftHsmTests"),
    ("free text logged", "src/SignPort.Core/HostLog.cs", "Code().IsMatch(outcome) ? outcome", "outcome.Length > 0 ? outcome", "PipelineTests"),
    ("no check after key open", PIPELINE, "if (Stop(approval, claims, answered, cancel) is { } late)",
     "if (Stop(approval, claims, answered, cancel) is { } late && answered < 0)", "PipelineTests"),
    ("withdrawal ignored", PIPELINE, "        if (approval.Withdrawn || cancel.IsCancellationRequested)\n        {\n            return Abandoned(cancel);",
     "        if (cancel.IsCancellationRequested)\n        {\n            return Abandoned(cancel);", "PipelineTests"),
    ("abandoned signature returned", PIPELINE, "        // Taken back while the provider was signing: the signature is discarded.\n        if (approval.Withdrawn || cancel.IsCancellationRequested)",
     "        // Taken back while the provider was signing: the signature is discarded.\n        if (approval.Withdrawn && cancel.IsCancellationRequested)", "PipelineTests"),
    ("turn not required", PIPELINE, "if (held is null)", "if (held is null && expires.Year == 0)", "PipelineTests"),
    ("signing start unbounded", PIPELINE, "time.GetElapsedTime(answered) > SignDeadline", "answered < 0", "PipelineTests"),
    ("signature not verified", PIPELINE, "if (!publicKey.VerifyHash(", "if (signature.Length == 0 && !publicKey.VerifyHash(", "PipelineTests"),
    ("exception message logged", "src/SignPort.Core/HostLog.cs", ".Append(current.GetType().FullName)",
     ".Append(current.GetType().FullName).Append(current.Message)", "PipelineTests"),
    ("consume jti unchecked", CONSUME, " && jti == claims.Jti", " && jti.Length > 0", "ConsumeTests"),
    ("consume attempt unchecked", CONSUME, "attemptId == claims.AttemptId", "attemptId.Length > 0", "ConsumeTests"),
    ("server error definitive", CONSUME, "            _ => ConsumeOutcome.Failed,\n", "            _ => ConsumeOutcome.Invalid,\n", "ConsumeTests"),
    ("content type unchecked", CONSUME, "if (response.Content.Headers.ContentType?.MediaType != \"application/json\")",
     "if (response.Content.Headers.ContentType is null)", "ConsumeTests"),
    ("consume response unbounded", CONSUME, "return length <= MaxResponseBytes && ", "return length > 0 && ", "ConsumeTests"),
    ("consume deadline unused", CONSUME, "limit.CancelAfter(deadline ?? Deadline);", "limit.CancelAfter((deadline ?? Deadline) + Deadline);", "ConsumeTests"),
    ("expect continue sent", CONSUME, "request.Headers.ExpectContinue = false;", "request.Headers.ExpectContinue = true;", "ConsumeTests"),
    ("redirect followed", PROVISIONER, "AllowAutoRedirect = false,", "AllowAutoRedirect = true,", "ConsumeTests"),
    ("hidden characters shown raw", CONSENT, "shown.Append(hidden ? ", "shown.Append(hidden && rune.Value == 0 ? ", "CertificateTests"),
    ("identifiers not masked", TEXT, "Email().Replace(Digits().Replace(text, \"***\"), \"***\")", "Email().Replace(text, \"***\")", "CertificateTests"),
    ("expired listed by default", CATALOG, "(includeExpired || summary.Eligibility != \"expired\")",
     "(includeExpired || summary.Eligibility.Length > 0)", "CertificateTests"),
    # P3-D2 trust actions (plan P3 §6.2, §6.3) and protocol 2 (§6.5).
    ("removal ignores the issuer", TRUST, "string.Equals(instance.Issuer, issuer, StringComparison.Ordinal)\n        && ", "", "TrustActionTests"),
    ("removal ignores the instance", TRUST, "\n        && string.Equals(instance.InstanceId, instanceId, StringComparison.Ordinal)", "", "TrustActionTests"),
    ("removal window bypassed", TRUST, "bool confirmed = prompt.Confirm(new TrustRemovalRequest(shown), cancel);", "bool confirmed = prompt is not null;", "TrustActionTests"),
    ("removal shows the request, not the record", TRUST, "prompt.Confirm(new TrustRemovalRequest(shown), cancel)",
     "prompt.Confirm(new TrustRemovalRequest(shown with { Keys = [], Issuer = issuer + \"/\" }), cancel)", "TrustActionTests"),
    ("record not re-matched under the lock", TRUST, "if (current.Length != 1 || !SameKeys(current[0], shown))", "if (current.Length < 0)", "TrustActionTests"),
    ("key set not re-matched", TRUST, "if (current.Length != 1 || !SameKeys(current[0], shown))", "if (current.Length != 1)", "TrustActionTests"),
    ("key coordinates not re-matched", TRUST,
     "            string.Equals(key.Kid, other.Kid, StringComparison.Ordinal)\n            && string.Equals(key.X, other.X, StringComparison.Ordinal)\n            && string.Equals(key.Y, other.Y, StringComparison.Ordinal)));",
     "            string.Equals(key.Kid, other.Kid, StringComparison.Ordinal)));", "TrustActionTests"),
    ("disconnection after confirmation ignored", TRUST, "                if (cancel.IsCancellationRequested)\n                {\n                    throw new Abandoned(ErrorCodes.NativeDisconnected);",
     "                if (cancel.IsCancellationRequested && snapshot.Instances.Count < 0)\n                {\n                    throw new Abandoned(ErrorCodes.NativeDisconnected);", "TrustActionTests"),
    ("removal takes other records", TRUST, "snapshot.Instances.Where(i => !ReferenceEquals(i, current[0]))", "snapshot.Instances.Where(i => i.Keys.Count < 0)", "TrustActionTests"),
    ("unreadable store reported untrusted", TRUST, "exception: exception);\n            return new TrustStatus(ErrorCodes.InternalError, null);",
     "exception: exception);\n            return new TrustStatus(null, null);", "TrustActionTests"),
    ("status issuer not exact", TRUST, "string.Equals(i.Issuer, issuer, StringComparison.Ordinal)", "string.Equals(i.Issuer, issuer, StringComparison.OrdinalIgnoreCase)", "TrustActionTests"),
    ("audit records the target", TRUST, "log.Write(HostEvent.TrustRemoval, code ?? \"OK\", exception: exception);",
     "log.Write(HostEvent.TrustRemoval, code ?? \"OK\", \"01936f3c-0000-7000-8000-0000000000aa\", exception);", "TrustActionTests"),
    ("protocol 2 action accepted in protocol 1", VALIDATOR1, "            && Matches(payload.GetProperty(\"authorization\"), Patterns.CompactJws(), maxLength: 8192, minLength: 16),\n        _ => false,",
     "            && Matches(payload.GetProperty(\"authorization\"), Patterns.CompactJws(), maxLength: 8192, minLength: 16),\n        _ => action is Actions.GetTrustStatus or Actions.RemoveTrust,", "ProtocolTests"),
    ("protocol 1 negotiation accepted in protocol 2", VALIDATOR2, "        Actions.GetCapabilities or Actions.ListCertificates or Actions.ReadCertificate or Actions.SignHash =>",
     "        Actions.GetVersion or Actions.GetCapabilities or Actions.ListCertificates or Actions.ReadCertificate or Actions.SignHash =>", "ProtocolTests"),
    ("failure of a protocol 2 request answered in protocol 1", DISPATCHER, "        trust is not null\n        && StrictJson.TryParse(message", "        trust is null\n        && StrictJson.TryParse(message", "ProtocolTests"),
    ("failure of a protocol 1 request answered in protocol 2", DISPATCHER, "        && RequestValidator2.IsValid(request)\n            ? Protocol.TrustVersion", "        && request.ValueKind == JsonValueKind.Object\n            ? Protocol.TrustVersion", "ProtocolTests"),
    ("protocol 2 refusal without a request id", DISPATCHER, "requestId is null ? Protocol.Version : version", "version", "ProtocolTests"),
    ("protocol 2 offered without trust actions", DISPATCHER, "trust is null ? [Protocol.Version] : [Protocol.Version, Protocol.TrustVersion]",
     "identity is null ? [Protocol.Version] : [Protocol.Version, Protocol.TrustVersion]", "ProtocolTests"),
    ("trust action listed in protocol 1", DISPATCHER, "                    if (protocol == Protocol.TrustVersion)\n",
     "                    if (protocol > 0)\n", "ProtocolTests"),
    ("declined removal reported done", DISPATCHER, "return refused is null\n", "return refused is null || refused == ErrorCodes.ConsentDeclined\n", "ProtocolTests"),
    ("removal accepts a key id", VALIDATOR2, "Closed(payload, [\"issuer\", \"instanceId\"], [])", "Closed(payload, [\"issuer\", \"instanceId\"], [\"kid\"])", "ProtocolTests"),
    ("trust issuer unchecked", VALIDATOR2, "Actions.GetTrustStatus => Closed(payload, [\"issuer\"], [])\n            && Matches(",
     "Actions.GetTrustStatus => Closed(payload, [\"issuer\"], [])\n            || Matches(", "ProtocolTests"),
    ("caller policy skipped", SESSION, "if (!callerAllowed)", "if (!callerAllowed && next.Message.Length < 0)", "SessionTests"),
    # P3-D2b (ADR-0019): release gate, pin identity, format 2, anchor, migration, recovery.
    # P3-D4 O-1 (ADR-0021): the distribution host refuses the legacy inventory.
    ("inventory refusal skipped", DISPATCHER, "case Actions.ListCertificates or Actions.ReadCertificate when inventoryRefused:", "case Actions.ListCertificates or Actions.ReadCertificate when inventoryRefused && certificates is not null:", "InventoryRefusalTests"),
    ("inventory refusal answers the wrong code", DISPATCHER, "return Refuse(requestId, ErrorCodes.OriginDenied, protocol, action);", "return Refuse(requestId, ErrorCodes.DriverUnavailable, protocol, action);", "InventoryRefusalTests"),
    ("refusal composed with a catalog accepted", DISPATCHER, "return catalog is null ? true : throw new ArgumentException(\"A host that refuses the inventory composes no catalog.\", nameof(catalog));", "return true;", "InventoryRefusalTests"),
    ("refusal not applied", DISPATCHER, "if (inventory != InventoryAccess.Refused)", "if (inventory != InventoryAccess.Refused || true)", "InventoryRefusalTests"),
    # P3-D4 stage 2 (ADR-0022): the typed verifier of the selection authorization.
    ("selection type not checked", SELSCH, "|| !Constant(header.GetProperty(\"typ\"), TokenType)", "|| !Constant(header.GetProperty(\"typ\"), \"signport-local-selection+jwt\") && false", "SelectionVerifierTests"),
    ("selection purpose not constant", SELSCH, "|| !Constant(value.GetProperty(\"purpose\"), Purpose)", "|| value.GetProperty(\"purpose\").ValueKind != JsonValueKind.String", "SelectionVerifierTests"),
    ("selection disclosure not constant", SELSCH, "|| !Constant(value.GetProperty(\"disclosure\"), Disclosure)", "|| value.GetProperty(\"disclosure\").ValueKind != JsonValueKind.String", "SelectionVerifierTests"),
    ("selection expiry takes a skew", SELVER, "|| now >= claims.Expires)", "|| now - policy.NotBeforeSkewSeconds >= claims.Expires)", "SelectionVerifierTests"),
    ("selection start takes no skew", SELVER, "if (now + policy.NotBeforeSkewSeconds < claims.NotBefore", "if (now < claims.NotBefore", "SelectionVerifierTests"),
    ("selection lifetime unbounded", SELVER, "if (claims.Expires - claims.IssuedAt > policy.MaxLifetimeSeconds", "if (claims.Expires - claims.IssuedAt > long.MaxValue", "SelectionVerifierTests"),
    ("selection origin not compared with the report", SELVER, "|| claims.Origin != origin)", "|| false)", "SelectionVerifierTests"),
    ("selection origin not compared with the issuer", SELVER, "if (claims.Origin != claims.Issuer ||", "if (false ||", "SelectionVerifierTests"),
    ("selection issuer and instance not compared", SELVER, "if (claims!.Issuer != instance.Issuer || claims.InstanceId != instance.InstanceId)", "if (claims!.Issuer != instance.Issuer && claims.InstanceId != instance.InstanceId)", "SelectionVerifierTests"),
    ("selection accepted on a store without pin identity", SELVER, "if (trust.Legacy || trust.StoreId is null)", "if (trust.Legacy && trust.StoreId is null && trust.Generation < 0)", "SelectionVerifierTests"),
    ("selection signature not verified", SELVER, "if (!Es256.Verify(key, Encoding.ASCII.GetBytes($\"{segments[0]}.{segments[1]}\"), signature))", "if (!Es256.Verify(key, Encoding.ASCII.GetBytes($\"{segments[0]}.{segments[1]}\"), signature) && signature.Length < 0)", "SelectionVerifierTests"),
    ("selection compact form unbounded", SELVER, "authorization.Length is < 16 or > MaxCompactCharacters", "authorization.Length is < 16 or > MaxCompactCharacters * 2", "SelectionVerifierTests"),
    ("selection ambiguous key accepted", SELVER, "if (matches.Count != 1)", "if (matches.Count == 0)", "SelectionVerifierTests"),
    # P3-D4 stage 3 (ADR-0021, ADR-0022): the selection service, the disclosure gate and the record binding.
    ("disclosure gate skips the binding", SELGATE, "return binding.Holds(snapshot);", "return true;", "SelectionServiceTests"),
    ("disclosure gate expiry takes a skew", SELGATE, "time.GetUtcNow().ToUnixTimeSeconds() >= limit", "time.GetUtcNow().ToUnixTimeSeconds() > limit", "SelectionServiceTests"),
    ("disclosure gate expiry ignored", SELGATE, "if (expiresUnix is { } limit && time.GetUtcNow().ToUnixTimeSeconds() >= limit)", "if (expiresUnix is { } limit && time.GetUtcNow().ToUnixTimeSeconds() >= limit + 3600)", "SelectionServiceTests"),
    ("selection gate not run", SELCORE, "DisclosureDecision decision = gate.Decide(binding, expires, cancel);", "DisclosureDecision decision = DisclosureDecision.Disclose;", "SelectionServiceTests"),
    ("selection answers with an unoffered certificate", SELCORE, "string.Equals(o.Sha256, chosen, StringComparison.Ordinal)", "true", "SelectionServiceTests"),
    ("selection window opens with nothing to offer", SELCORE, "if (offers.Count == 0)", "if (offers.Count < 0)", "SelectionServiceTests"),
    ("selection ignores a cancelled connection", SELCORE, "if (chosen is null)\n        {\n            return Done(cancel.IsCancellationRequested ? ErrorCodes.NativeDisconnected : ErrorCodes.ConsentDeclined);", "if (chosen is null)\n        {\n            return Done(ErrorCodes.ConsentDeclined);", "SelectionServiceTests"),
    ("selection runs without the turn", SELCORE, "if (held is null)", "if (held is null && false)", "SelectionServiceTests"),
    ("signing result built for identification", SELCORE, "command.Purpose == SelectionPurpose.Signing ? SelectionResults.Signing(id, selected) : SelectionResults.Identify(id, selected)", "SelectionResults.Signing(id, selected)", "SelectionServiceTests"),
    ("record binding ignores the pins", SELBIND, "current[0].PinIdOf(key.Kid) is { } pin && pin == Record.PinIdOf(key.Kid)", "current[0].PinIdOf(key.Kid) is { }", "SelectionServiceTests"),
    ("record binding ignores the store", SELBIND, "snapshot.Legacy || snapshot.StoreId != StoreId", "snapshot.Legacy", "SelectionServiceTests"),
    ("selection chain unbounded", SELCRYPTO, "if (kept.Count >= MaxIntermediates)", "if (kept.Count >= MaxIntermediates * 10)", "SelectionCertificatesTests"),
    ("selection label shows the full document", SELCRYPTO, "$\"e-CPF ***.***.{digits[6..9]}-**\"", "$\"e-CPF {digits}\"", "SelectionCertificatesTests"),
    # Issuer-origin equality of the signing authorization (ADR-0020): one signing origin per installation.
    ("signing origin not compared with the issuer", VERIFIER, "if (claims.Origin != instance.Issuer)", "if (claims.Origin != instance.Issuer && claims.Origin.Length < 0)", "VerifierTests"),
    # P3-D4 hardening (ADR-0021, ADR-0022): lock coverage, disclosure checks, size limits, the window clock and the root determination.
    # P3-D5 control 1: links. The owner and access-list checks exist on Windows only, which this tool does not run on.
    ("lock created behind a linked directory", STORE, "        TrustDirectory.RefuseLinkedDirectory(directory);\n        return TrustDirectory.OpenLock(LockPath);", "        return TrustDirectory.OpenLock(LockPath);", "TrustDirectoryTests"),
    ("linked directory accepted", PLACE, "        RefuseLink(directory);\n        if", "        if", "TrustDirectoryTests"),
    ("linked trust.json accepted", PLACE, "found.HasFlag(FileAttributes.ReparsePoint))", "found.HasFlag(FileAttributes.ReparsePoint) && !path.EndsWith(\"trust.json\", StringComparison.Ordinal))", "TrustDirectoryTests"),
    ("linked anchor accepted", PLACE, "found.HasFlag(FileAttributes.ReparsePoint))", "found.HasFlag(FileAttributes.ReparsePoint) && !path.EndsWith(\"trust.anchor\", StringComparison.Ordinal))", "TrustDirectoryTests"),
    ("selection gate reads without the lock", STORE, "        using (writer)\n        {\n            return decide(ReadSnapshot(until, holdsLock: true, cancel));\n        }",
     "        writer.Dispose();\n        return decide(ReadSnapshot(until, holdsLock: true, cancel));", "SelectionServiceTests"),
    ("disclosure gate skips the cancellation check under the lock", SELGATE, "underLock?.Invoke(snapshot);\n                    if (cancel.IsCancellationRequested)",
     "underLock?.Invoke(snapshot);\n                    if (cancel.IsCancellationRequested && underLock is null)", "SelectionServiceTests"),
    ("disclosure gate answers a cancellation under the lock as a refusal", SELGATE, "cancelled = true;", "cancelled = false;", "SelectionServiceTests"),
    ("selection window measured on a doubled clock", SELCORE, "if (time.GetElapsedTime(opened) > lifetime)", "if (time.GetElapsedTime(opened) > lifetime + lifetime)", "SelectionServiceTests"),
    ("selection offers a certificate over the size limits", SELCORE, "SelectionLimits.Fits(c) && ", "", "SelectionServiceTests"),
    ("selection result writer accepts an oversize certificate", SELCORE, "if (!SelectionLimits.Fits(certificate))", "if (certificate.Der.Length < 0)", "SelectionServiceTests"),
    ("selection size limit raised", SELCRYPTO, "public const int MaxDerBytes = 12288;", "public const int MaxDerBytes = 20000;", "SelectionServiceTests"),
    ("selection chain limit unchecked in the limits", SELCRYPTO, "&& certificate.Intermediates.Count <= MaxIntermediates", "", "SelectionServiceTests"),
    ("offer hides the issuer", SELCORE, "— emitido por {ConsentText.Visible(offer.Issuer)} ", "", "SelectionTextTests"),
    ("offer hides the fingerprint", SELCORE, " — impressão digital {Fingerprint(offer.Sha256)}", "", "SelectionTextTests"),
    ("provider offers an oversize leaf", SELCRYPTO, " || found.Der.Length > SelectionLimits.MaxDerBytes", "", "SelectionCertificatesTests"),
    ("root determination by name only", SELCRYPTO, "Check.Verified => RootKind.SelfSigned,", "Check.Verified or Check.Failed => RootKind.SelfSigned,", "SelectionCertificatesTests"),
    ("every self-named certificate kept", SELCRYPTO, "Check.Verified => RootKind.SelfSigned,",
     "Check.Verified => RootKind.Other,", "SelectionCertificatesTests"),
    ("unreadable certificate offered as an intermediate", SELCRYPTO, "SelfSignedRoot.Classify(der) == RootKind.Other", "SelfSignedRoot.Classify(der) != RootKind.SelfSigned", "SelectionCertificatesTests"),
    ("schema shape of a DER not checked", SELCRYPTO, "&& der[0] == 0x30", "", "SelectionServiceTests"),
    ("late choice accepted", SELCORE, "if (time.GetElapsedTime(opened) > lifetime)", "if (TimeSpan.Zero > lifetime)", "SelectionServiceTests"),
    ("root signature accepted with a broken signature", SELCRYPTO, ": rsa.VerifyData(tbs.Span, signature, HashOf(algorithm), RSASignaturePadding.Pkcs1) ? Check.Verified : Check.Failed;",
     ": rsa.KeySize > 0 ? Check.Verified : Check.Failed;", "SelectionCertificatesTests"),
    ("elliptic root signature accepted without verification", SELCRYPTO, ": ecdsa.VerifyData(tbs.Span, signature, HashOf(algorithm), DSASignatureFormat.Rfc3279DerSequence) ? Check.Verified : Check.Failed;",
     ": ecdsa.KeySize > 0 ? Check.Verified : Check.Failed;", "SelectionCertificatesTests"),
    ("intermediate over the size limit kept", SELCRYPTO, "SelectionLimits.IsDer(der) && ", "", "SelectionCertificatesTests"),
    ("release refusal ignored", PIPELINE, "ReleaseDecision decision = gate.Decide(binding, cancel);",
     "ReleaseDecision decision = gate.Decide(binding, cancel) != ReleaseDecision.Cancelled ? ReleaseDecision.Released : ReleaseDecision.Cancelled;", "RevocationTests"),
    ("gate reads without the lock", STORE, "        using (writer)\n        {\n            return decide(ReadSnapshot(until, holdsLock: true, cancel));\n        }",
     "        writer.Dispose();\n        return decide(ReadSnapshot(until, holdsLock: true, cancel));", "RevocationTests"),
    # Reader of a pair that stays apart (the writer between its two renames): the last read is made under the lock.
    ("reader last read without the lock", STORE, "        using (writer)\n        {\n            return ReadPair(until, cancel);\n        }",
     "        writer.Dispose();\n        return ReadPair(until, cancel);", "TrustStoreFormat2Tests"),
    ("update re-enters the lock on a mismatch", STORE, "TrustSnapshot current = ReadSnapshot(null, holdsLock: true, CancellationToken.None);",
     "TrustSnapshot current = ReadSnapshot(null, holdsLock: false, CancellationToken.None);", "TrustStoreFormat2Tests"),
    ("signing deadline applied at the gate", PIPELINE, "        ReleaseDecision decision = gate.Decide(binding, cancel);",
     "        if (Stop(approval, claims, answered, cancel) is { } overdue)\n        {\n            return Refuse(requestId, overdue);\n        }\n\n        ReleaseDecision decision = gate.Decide(binding, cancel);", "RevocationTests"),
    ("second verification pin not compared", PIPELINE, "if (!binding.SameAs(current.Binding))", "if (current.Binding is null)", "RevocationTests"),
    ("check after consumption omitted", PIPELINE, "        if (Revoked(requestId, binding))\n        {\n            return Refuse(requestId, ErrorCodes.InstanceUntrusted);\n        }\n\n        byte[] digest",
     "        byte[] digest", "RevocationTests"),
    ("check before signing omitted", PIPELINE, "            if (Revoked(requestId, binding))\n            {\n                return Refuse(requestId, ErrorCodes.InstanceUntrusted);\n            }\n\n            // Exactly once",
     "            // Exactly once", "RevocationTests"),
    ("incomplete binding accepted", PIPELINE, "return !result.Succeeded || result.Binding is { IsComplete: true }", "return !result.Succeeded || result.Binding is not null", "RevocationTests"),
    ("pin compared by key id only", STORE, "&& i.Keys.Any(k => i.PinIdOf(k.Kid) == binding.PinId));", "&& i.Keys.Any(k => k.Kid is not null));", "RevocationTests"),
    ("pin regenerated on every write", STORE, "pins[key.Kid] = (unchanged ? before!.PinIdOf(key.Kid) : null) ?? TrustLimits.NewUuid();", "pins[key.Kid] = (unchanged && before is null ? before!.PinIdOf(key.Kid) : null) ?? TrustLimits.NewUuid();", "TrustStoreFormat2Tests"),
    ("pin kept for other key material", STORE, "bool unchanged = before is not null && before.Keys.Any(k => k == key);", "bool unchanged = before is not null;", "TrustStoreFormat2Tests"),
    ("reader reads the store before the anchor", STORE,
     "        TrustAnchor? anchor = ReadAnchor(until, cancel);\n        betweenReads?.Invoke();\n        TrustSnapshot? stored = ReadStore(until, cancel);",
     "        TrustSnapshot? stored = ReadStore(until, cancel);\n        betweenReads?.Invoke();\n        TrustAnchor? anchor = ReadAnchor(until, cancel);", "TrustStoreFormat2Tests"),
    ("missing anchor accepted", STORE, "        if (anchor is null)\n        {\n            throw Mismatch(\"A format 2 store has no anchor.\");\n        }",
     "        if (anchor is null)\n        {\n            return stored;\n        }", "TrustStoreFormat2Tests"),
    ("generation behind the anchor accepted", STORE, "return anchor.StoreId == stored.StoreId && stored.Generation >= anchor.Generation", "return anchor.StoreId == stored.StoreId", "TrustStoreFormat2Tests"),
    ("store identity not compared", STORE, "return anchor.StoreId == stored.StoreId && stored.Generation >= anchor.Generation", "return stored.Generation >= anchor.Generation", "TrustStoreFormat2Tests"),
    ("format 1 beside a plain anchor accepted", STORE, "return anchor is null || anchor.Migrating ? stored : throw Mismatch(\"A format 1 store beside an anchor that is not a migration.\");",
     "return stored;", "TrustStoreFormat2Tests"),
    ("migration mark not written", STORE, "WriteAnchor(new TrustAnchor(storeId, 1, Migrating: true));", "WriteAnchor(new TrustAnchor(storeId, 1, Migrating: false));", "TrustStoreFormat2Tests"),
    ("recovery leaves stray copies", STORE, "        CleanStrayTemporaries();\n        string storeId = TrustLimits.NewUuid();\n        long generation", "        string storeId = TrustLimits.NewUuid();\n        long generation", "TrustStoreFormat2Tests"),
    ("recovery generation not above the anchor", STORE, "long generation = Math.Min(floor, TrustLimits.MaxGeneration - 1) + 1;", "long generation = Math.Min(floor, TrustLimits.MaxGeneration - 1) + 0;", "TrustStoreFormat2Tests"),
    ("migration without the signing turn", COMMAND, "using IDisposable? held = turn is null ? new NoTurn() : turn(TimeSpan.FromSeconds(wait), CancellationToken.None);",
     "using IDisposable? held = new NoTurn();", "TrustMigrationCommandTests"),
    ("recovery without confirmation", COMMAND, "if (arguments is not [_, _, \"--confirm\"])", "if (arguments.Count < 2)", "TrustMigrationCommandTests"),
    ("removal ignores the pins of the confirmed record", TRUST, "        && SamePins(current, shown)\n", "", "TrustActionTests"),
    ("a mismatch refused without a second look", STORE, "when (exception.Problem == TrustStoreProblem.Rollback)\n            {\n                try\n                {\n                    return ReadPair(until, cancel);", "when (exception.Problem == TrustStoreProblem.Busy)\n            {\n                try\n                {\n                    return ReadPair(until, cancel);", "TrustStoreFormat2Tests"),
    ("duplicate pin id accepted", STORE, "|| !Patterns.Uuid().IsMatch(pin) || !pinIds.Add(pin))", "|| !Patterns.Uuid().IsMatch(pin))", "TrustStoreFormat2Tests"),
    ("generation zero accepted", STORE, "|| !counter.TryGetInt64(out generation) || generation is < 1 or > TrustLimits.MaxGeneration)", "|| !counter.TryGetInt64(out generation) || generation is < 0 or > TrustLimits.MaxGeneration)", "TrustStoreFormat2Tests"),
    ("gate failure not logged", PIPELINE, "if (decision == ReleaseDecision.Failed)", "if (decision == ReleaseDecision.Cancelled && decision == ReleaseDecision.Failed)", "RevocationTests"),
    # P3-D4 dispatcher wiring (selectCertificate, protocol 2)
    ("selection action listed without the service", DISPATCHER, "                        if (Selects)\n", "                        if (trust is not null)\n", "SelectionDispatcherTests"),
    ("selection served without the composed service", DISPATCHER, "case Actions.SelectCertificate when Selects && protocol == Protocol.TrustVersion:", "case Actions.SelectCertificate when protocol == Protocol.TrustVersion:", "SelectionDispatcherTests"),
    ("connection token not passed to the service", DISPATCHER, "SelectionOutcome outcome = selection!.Select(command, cancel);", "SelectionOutcome outcome = selection!.Select(command, CancellationToken.None);", "SelectionDispatcherTests"),
    ("provider ignores chain determinacy", SELCRYPTO, "ChainDeterminate = SelectionChain.Determinate(issuers),", "ChainDeterminate = true,", "SelectionCertificatesTests"),
    ("selection purpose always identify", DISPATCHER, "bool signing = payload.GetProperty(\"purpose\").GetString() == \"select-signing-certificate\";", "bool signing = payload.GetProperty(\"purpose\").GetString() == \"identify-only\";", "SelectionDispatcherTests"),
    ("selection authorization dropped", DISPATCHER, "signing ? payload.GetProperty(\"authorization\").GetString()! : null", "null", "SelectionDispatcherTests"),
    ("selection refusal code replaced", DISPATCHER, "return Refuse(requestId, outcome.Code!, protocol, Actions.SelectCertificate);", "return Refuse(requestId, ErrorCodes.InternalError, protocol, Actions.SelectCertificate);", "SelectionDispatcherTests"),
    ("selection result truncated", DISPATCHER, "foreach (JsonProperty member in result.RootElement.EnumerateObject())", "foreach (JsonProperty member in result.RootElement.EnumerateObject().Take(1))", "SelectionDispatcherTests"),
    ("indeterminate chain offered for signing", SELCORE, "(c.KeyAlgorithm == \"RSA\" && c.ChainDeterminate)", "(c.KeyAlgorithm == \"RSA\")", "SelectionDispatcherTests"),
    ("unverified self-named certificate kept as ordinary", SELCRYPTO, "Check.Unsupported => RootKind.Undetermined,", "Check.Unsupported => RootKind.Other,", "SelectionCertificatesTests"),
    ("chain determinacy ignores undetermined", SELCRYPTO, "SelfSignedRoot.Classify(der) != RootKind.Undetermined);", "SelfSignedRoot.Classify(der) != RootKind.SelfSigned);", "SelectionCertificatesTests"),
]


def dotnet(*arguments):
    return subprocess.run(["dotnet", *arguments], capture_output=True, text=True, timeout=600)


def main():
    check = "--check" in sys.argv[1:]
    for name, file, original, _, _ in MUTANTS:
        count = pathlib.Path(file).read_text(encoding="utf-8").count(original)
        if count != 1:
            sys.exit(f"mutant '{name}': anchor found {count} times in {file}")
    if check:
        print(f"{len(MUTANTS)} anchors found")
        return

    project = "tests/SignPort.Core.Tests"
    survived = []
    for name, file, original, mutant, test_class in MUTANTS:
        path = pathlib.Path(file)
        source = path.read_bytes()
        try:
            path.write_text(source.decode("utf-8").replace(original, mutant), encoding="utf-8")
            build = dotnet("build", project, "-c", "Release", "--no-restore")
            if build.returncode != 0:
                sys.exit(f"mutant '{name}' does not compile:\n{build.stdout[-3000:]}")
            run = dotnet("run", "--project", project, "-c", "Release", "--no-build", "--",
                         "-class", f"SignPort.Core.Tests.{test_class}")
            killed = run.returncode != 0 and "Failed: 0," not in run.stdout
            print(f"mutant {'killed  ' if killed else 'SURVIVED'} {name}", flush=True)
            if not killed:
                survived.append(name)
                print(run.stdout[-1500:])
        finally:
            path.write_bytes(source)
    if dotnet("build", project, "-c", "Release", "--no-restore").returncode != 0:
        sys.exit("the restored sources do not build")
    print(f"{len(MUTANTS) - len(survived)}/{len(MUTANTS)} mutants killed")
    if survived:
        sys.exit(1)


if __name__ == "__main__":
    main()
