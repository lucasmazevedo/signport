#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Targeted mutations of the security decisions of D2 to D5. Each mutant must compile and make its test
class fail. Run from apps/desktop with the SDK environment of eng/env.sh; the sources are restored
after each mutant. Usage: python3 -I eng/mutate.py [--check]  (--check only verifies the anchors)."""
import pathlib
import subprocess
import sys

VERIFIER = "src/SignPort.Security/AuthorizationVerifier.cs"
STORE = "src/SignPort.Security/TrustStore.cs"
PROVISIONER = "src/SignPort.Security/TrustProvisioner.cs"
PIPELINE = "src/SignPort.Core/SigningPipeline.cs"
CONSUME = "src/SignPort.Security/HttpConsumeClient.cs"
CONSENT = "src/SignPort.Core/Consent.cs"
TEXT = "src/SignPort.Cryptography/CertificateText.cs"
CATALOG = "src/SignPort.Cryptography/CertificateCatalog.cs"
PKCS11 = "src/SignPort.Cryptography/Pkcs11Keys.cs"
MODULES = "src/SignPort.Cryptography/Pkcs11Modules.cs"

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
    ("write not revalidated", STORE, "_ = Parse(content);", "", "TrustStoreTests"),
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
    ("unusable certificate consumed", PIPELINE, "if (keys.Refusal(claims.CertificateSha256) is { } unusable)",
     "if (keys.Refusal(claims.CertificateSha256) is { } unusable && unusable.Length == 0)", "PipelineTests"),
    ("digest info altered", PKCS11, "0x05, 0x00, 0x04, 0x20];", "0x05, 0x00, 0x04, 0x21];", "Pkcs11RuleTests"),
    ("module path unrestricted", MODULES, "|| !UnderSystemDirectory(path))", ")", "Pkcs11RuleTests"),
    ("module architecture unchecked", MODULES, "return (OperatingSystem.IsWindows() || !Writable(path)) && MatchesProcess(path);",
     "return OperatingSystem.IsWindows() || !Writable(path);", "Pkcs11RuleTests"),
    ("protected path not required", PKCS11, "if (!module.SessionAuthenticatedByCaller && !slot.GetTokenInfo().TokenFlags.ProtectedAuthenticationPath)",
     "if (!module.SessionAuthenticatedByCaller && slot is null)", "SoftHsmTests"),
    ("unverified token used", PKCS11, "&& module.VerifiedTokens.Contains(", "|| !module.VerifiedTokens.Contains(", "SoftHsmTests"),
    ("authority listed", PKCS11, "c.Id.Length > 0 && !IsAuthority(c.Der))", "c.Id.Length > 0)", "SoftHsmTests"),
    ("sign flag ignored", PKCS11, "if (!flags[0].GetValueAsBool())", "if (flags.Count == 0)", "SoftHsmTests"),
    ("per-use login ignored", PKCS11, "return !flags[1].CannotBeRead && flags[1].GetValueAsBool()", "return flags.Count == 0", "SoftHsmTests"),
    ("replaced token signed", PKCS11, "if (IdOf(session, certificateSha256) is not { } current || !current.AsSpan().SequenceEqual(id))",
     "if (id.Length == 0)", "SoftHsmTests"),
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
