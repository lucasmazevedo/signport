# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
M = [
 ("N43 rule CHECK_IF_DECLARED (legacy hard-fail)", S+"validation/policy.py", "REVOCATION_RULE = RevocationCheckingRule.CRL_OR_OCSP_REQUIRED", "REVOCATION_RULE = RevocationCheckingRule.CHECK_IF_DECLARED"),
 ("N44 intermediates NO_CHECK", S+"validation/policy.py", "intermediate_ca_cert_rule=REVOCATION_RULE,", "intermediate_ca_cert_rule=RevocationCheckingRule.NO_CHECK,"),
 ("N45 trust_roots omitted (system fallback)", S+"validation/context.py", "        trust_roots=trust.roots(),\n", ""),
 ("N46 extra_trust_roots instead of trust_roots", S+"validation/context.py", "        trust_roots=trust.roots(),\n", "        extra_trust_roots=trust.roots(),\n"),
 ("N47 non-good evidence treated as passed", S+"validation/certificate.py", "return Check.passed() if evidence is Status.GOOD else Check.indeterminate(explained[evidence])", "return Check.passed()"),
 ("N48 CRL signature not verified", S+"validation/evidence.py", "if not crl.is_signature_valid(issuer.public_key()):", "if False:"),
 ("N49 OCSP delegated EKU not checked", S+"validation/evidence.py", "        if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:\n            continue\n", ""),
 ("N50 nextUpdate (staleness) ignored", S+"validation/evidence.py", "    if t > _utc(next_update):", "    if False:"),
 ("N51 applicable hold read as good", S+"validation/evidence.py", 'return _Finding(Status.SUSPENDED, f"{kind}-hold", diagnostics)', 'return _Finding(Status.GOOD, f"{kind}-hold", diagnostics)'),
 ("N52 indeterminate decided as valid", S+"validation/checks.py", "    if CheckStatus.INDETERMINATE in statuses:\n        return Decision.INDETERMINATE", "    if CheckStatus.INDETERMINATE in statuses:\n        return Decision.VALID"),
 ("N53 evidence REVOKED does not downgrade library OK", S+"validation/certificate.py", "    if evidence is Status.REVOKED:  # proven permanent revocation\n        return Check.failed(C.REVOKED)", "    if False:\n        return Check.failed(C.REVOKED)"),
 ("N54 invalid evidence read as revocation", S+"validation/evidence.py", 'return _Finding(Status.INVALID, "crl-signature")', 'return _Finding(Status.REVOKED, "crl-signature")'),
 ("N55 allow_fetching enabled", S+"validation/context.py", "allow_fetching=fetchers is not None,", "allow_fetching=True,"),
 ("N56 strict revinfo policy not passed", S+"validation/context.py", "        revinfo_policy=STRICT_REVOCATION,\n", ""),
 ("N57 trust root self-signature not required", S+"validation/trust.py", "    if cert.subject != cert.issuer:", "    if False:"),
 ("N58 manifest hash not compared", S+"validation/trust.py", "if not hmac.compare_digest(manifest_sha256, expected_manifest_sha256):", "if False:"),
 ("N59 OCSP responder signature not verified", S+"validation/evidence.py", "    if not _verify(\n        responder.public_key(), resp.signature, resp.tbs_response_bytes, resp.signature_hash_algorithm\n    ):", "    if False:"),
 ("N60 never-promote guard removed (certificate)", S+"validation/certificate.py", "if decision is Decision.VALID and library is not LibraryOutcome.OK:", "if False:"),
 ("N61 pyHanko trust cross-check removed", S+"validation/signatures.py", "if decision is Decision.VALID and not status.trusted:", "if False:"),
 ("N62 KU library failure ignored", S+"validation/certificate.py", "            library = LibraryOutcome.KEY_USAGE\n", "            pass\n"),
 ("N63 PDF integrity not checked", S+"validation/signatures.py", "    if not status.intact:", "    if False:"),
 ("N64 hold treated as permanent revocation", S+"validation/evidence.py", "    if not hold:\n        return _Finding(Status.REVOKED", "    if True:\n        return _Finding(Status.REVOKED"),
 ("N65 permanent revocation requires currency", S+"validation/evidence.py", "    if not hold:\n        return _Finding(Status.REVOKED", "    if not hold and applicable is None:\n        return _Finding(Status.REVOKED"),
 ("N66 hold-vs-good conflict rule removed", S+"validation/evidence.py", "if Status.SUSPENDED in statuses and Status.GOOD in statuses:", "if False:"),
 ("N67 CRL date coherence not checked", S+"validation/evidence.py", "    if revoked_at > this_update:", "    if False:"),
 ("N68 OCSP critical extensions ignored", S+"validation/evidence.py", "    if _ocsp_has_critical_extensions(resp):", "    if False:"),
 ("N69 delegated responder revocation not checked", S+"validation/evidence.py", "        problem = _responder_not_revoked(candidate, issuer, crls, t)", "        problem = None"),
 ("N70 invalidityDate diagnostics dropped", S+"validation/evidence.py", "    diagnostics = _invalidity_diagnostics(entry, revoked_at, t)", "    diagnostics = ()"),
 ("N71 not-current read as invalid", S+"validation/evidence.py", 'return _Finding(Status.NOT_CURRENT, f"{kind}-stale")', 'return _Finding(Status.INVALID, f"{kind}-stale")'),
 ("N72 delegated responder validity not checked", S+"validation/evidence.py", "        if not _utc(candidate.not_valid_before_utc) <= t <= _utc(candidate.not_valid_after_utc):", "        if False:"),
 ("N73 OCSP CertID issuer key hash ignored", S+"validation/evidence.py", "single.issuer_key_hash == digest(_key_bits(issuer))", "True"),
 ("N74 library-only rejection reported as proven revocation", S+"validation/certificate.py", "return Check.failed(C.REVOCATION_REJECTED_BY_LIBRARY)", "return Check.failed(C.REVOKED)"),
]
import sys
ONLY = set(sys.argv[1:]) or {m[0].split()[0] for m in M}
env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1")
backup = os.environ.get("MUT_BACKUP") or tempfile.mkdtemp(prefix="signport-mut-")
shutil.rmtree(backup, ignore_errors=True); shutil.copytree(E + "/src", backup)
for name, rel, old, new in [m for m in M if m[0].split()[0] in ONLY]:
    path = os.path.join(E, rel); text = open(path).read()
    if text.count(old) != 1:
        print(f"{name:52} NOT APPLIED (count={text.count(old)})", flush=True); continue
    open(path, "w").write(text.replace(old, new))
    t = time.time()
    r = subprocess.run([shutil.which("uv") or "uv", "run", "--locked", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests/unit/test_validation_foundation.py", "tests/unit/test_trust_bundle.py", "tests/integration/test_validation_offline.py", "tests/integration/test_external_signing.py", "tests/integration/test_multi_signature_validation.py"],
                       cwd=E, env=env, capture_output=True, text=True, timeout=900)
    last = [l for l in r.stdout.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [r.stdout[-200:]]
    print(f"{name:52} {'DETECTED' if r.returncode else 'SURVIVED'} [{last[0].strip()}] {time.time()-t:.0f}s", flush=True)
    shutil.rmtree(E + "/src"); shutil.copytree(backup, E + "/src")
r = subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True)
print("src restored identical:", r.returncode == 0, flush=True)
