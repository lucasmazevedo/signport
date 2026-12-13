#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Targeted mutations of the security decisions of D2. Each mutant must compile and make its test
class fail. Run from apps/desktop with the SDK environment of eng/env.sh; the sources are restored
after each mutant. Usage: python3 -I eng/mutate.py [--check]  (--check only verifies the anchors)."""
import pathlib
import subprocess
import sys

VERIFIER = "src/SignPort.Security/AuthorizationVerifier.cs"
STORE = "src/SignPort.Security/TrustStore.cs"
PROVISIONER = "src/SignPort.Security/TrustProvisioner.cs"
PIPELINE = "src/SignPort.Core/SigningPipeline.cs"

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
    ("consent ignored", PIPELINE, "if (!consent.Confirm(verified.Instance!, claims.Consent, expires))",
     "if (!consent.Confirm(verified.Instance!, claims.Consent, expires) && expires.Year == 0)", "PipelineTests"),
    ("no verification after consent", PIPELINE, "Verification current = Verify(requestId, command);", "Verification current = verified;", "PipelineTests"),
    ("consent given another record", PIPELINE, "Confirm(verified.Instance!, claims.Consent, expires))", "Confirm(trust().Instances[^1], claims.Consent, expires))", "PipelineTests"),
    ("unknown outcome consumes", PIPELINE, "_ => ErrorCodes.AuthorizationConsumeFailed,", "_ => null,", "PipelineTests"),
    ("late consume accepted", PIPELINE, "time.GetElapsedTime(asked, answered) > ConsumeDeadline", "asked > answered", "PipelineTests"),
    ("certificate not re-read", PIPELINE, "if (again is null || !Is(again, claims.CertificateSha256))", "if (again is null)", "PipelineTests"),
    ("provider fingerprint trusted", PIPELINE, "if (certificate is null || !Is(certificate, claims.CertificateSha256))", "if (certificate is null)", "PipelineTests"),
    ("free text logged", "src/SignPort.Core/HostLog.cs", "Code().IsMatch(outcome) ? outcome", "outcome.Length > 0 ? outcome", "PipelineTests"),
    ("no check after key open", PIPELINE, "            if (!InTime(claims, answered))\n            {\n",
     "            if (answered < 0)\n            {\n", "PipelineTests"),
    ("signature not verified", PIPELINE, "if (!publicKey.VerifyHash(", "if (signature.Length == 0 && !publicKey.VerifyHash(", "PipelineTests"),
    ("exception message logged", "src/SignPort.Core/HostLog.cs", ".Append(current.GetType().FullName)",
     ".Append(current.GetType().FullName).Append(current.Message)", "PipelineTests"),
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
