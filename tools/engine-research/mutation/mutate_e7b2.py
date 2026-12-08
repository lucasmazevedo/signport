# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery E7b.2 (AD-RB generation; development tool, not shipped).
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
P = S + "policies/icp_brasil/"
REG, ST = P + "registry.py", P + "state.py"
ADRB, PROF, FIELD, SVC = S + "pdf/adrb.py", S + "pdf/policy_profile.py", S + "pdf/signature_field.py", S + "service.py"
M = [
 ("M-B01 sigPolicyId omitted", [(ADRB, "        cades_signed_attrs=CAdESSignedAttrSpec(signature_policy_identifier=policy_identifier(policy))", "        cades_signed_attrs=None")]),
 ("M-B02 FILE hash in sigPolicyHash", [(REG, '"digest": bytes.fromhex(policy.internal_hash),', '"digest": bytes.fromhex(policy.file_sha256),')]),
 ("M-B04 NULL parameters in the policy hash", [(REG, '{"algorithm": "sha256", "parameters": None}', '{"algorithm": "sha256"}')]),
 ("M-B05 /Adobe.PPKLite kept", [(ADRB, "        sig_obj[generic.pdf_name(\"/Filter\")] = generic.pdf_name(expectation.filter)", "        pass")]),
 ("M-B06 ETSI.CAdES.detached kept", [(ADRB, "subfilter=SigSeedSubFilter.PBAD_PADES", "subfilter=SigSeedSubFilter.PADES")]),
 ("M-B07 completion accepts a revoked policy", [(SVC, "        refusal = completion_refusal(loaded.policy, context, now)", "        refusal = None")]),
 ("M-B08 signing period not checked", [(ST, "    if entry.not_after is not None and now > entry.not_after:", "    if False:")]),
 ("M-B09 bindings accept three attributes", [(PROF, "ADRB_ATTRIBUTES = frozenset(\n    {CONTENT_TYPE_OID, MESSAGE_DIGEST_OID, SIGNING_CERTIFICATE_V2_OID, SIG_POLICY_ID_OID}\n)", "ADRB_ATTRIBUTES = frozenset(\n    {CONTENT_TYPE_OID, MESSAGE_DIGEST_OID, SIGNING_CERTIFICATE_V2_OID}\n)")]),
 # M-B10 (recovery without the normative context) is OBSOLETE by design since E7B2-R04 (ADR-0016):
 # recovery reconciles under the durable publication authorization; A10 in mutate_e7b2r.py
 # re-introduces the normative re-decision instead.
 ("M-B11a preparation dictionary post-condition off", [(ADRB, "        check_signature_dictionary(_signature_dictionary(prepared_pdf, field_name), expectation)", "        pass")]),
 ("M-B11b binding dictionary check off", [(FIELD, "                check_signature_dictionary(sig, expectation)", "                pass")]),
 ("M-B12 signingTime included (non-PAdES attributes)", [(ADRB, "        prep_digest.document_digest, _MD, attr_settings=attr_settings, use_pades=True", "        prep_digest.document_digest, _MD, attr_settings=attr_settings, use_pades=False")]),
 ("M-B13 two spuri qualifiers", [(REG, "                    SigPolicyQualifierInfo(\n                        {\"sig_policy_qualifier_id\": \"sp_uri\", \"sig_qualifier\": core.IA5String(policy.url)}\n                    )\n", "                    SigPolicyQualifierInfo(\n                        {\"sig_policy_qualifier_id\": \"sp_uri\", \"sig_qualifier\": core.IA5String(policy.url)}\n                    ),\n                    SigPolicyQualifierInfo(\n                        {\"sig_policy_qualifier_id\": \"sp_uri\", \"sig_qualifier\": core.IA5String(policy.url)}\n                    )\n")]),
 ("X01 digestAlgorithms with NULL", [(ADRB, '            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": _MD, "parameters": None})],', '            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": _MD})],')]),
 ("X02 SignerInfo.digestAlgorithm with NULL", [(ADRB, '            "digest_algorithm": algos.DigestAlgorithm({"algorithm": _MD, "parameters": None}),', '            "digest_algorithm": algos.DigestAlgorithm({"algorithm": _MD}),')]),
 ("X03 CMS encoding re-check off", [(PROF, "    if [a.dump() for a in digest_algorithms] != [SHA256_NO_PARAMETERS_DER]:", "    if False:")]),
 ("X04 completion skips the normative context", [(SVC, "            x509.load_der_x509_certificate(prepared.certificate_der), prepared.signed_attrs_der, signature\n        )\n        await self._require_normative(loaded, self._clock.now())", "            x509.load_der_x509_certificate(prepared.certificate_der), prepared.signed_attrs_der, signature\n        )")]),
 ("X05 preparation ignores the generation refusal", [(SVC, "        refusal = generation_refusal(entry, context, now)", "        refusal = None")]),
 ("X06 signer certificate profile skipped", [(ADRB, "    check_signer_certificate(crypto_cert, policy, signing_time)", "    pass")]),
 ("X07 signer validity not checked", [(ADRB, "    if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:", "    if False:")]),
 ("X08 binding to a newer LPA accepted", [(SVC, "        if from_rfc3339(loaded.binding.lpa_next_update) > context.lpa.next_update:", "        if False:")]),
 ("X09 context read before the keyring freshness check", [(SVC, "        with _guard(), self._shared():  # keyring freshness first (REV-16), then the catalog", "        with _guard():")]),
 ("X10 frozen sigPolicyId not compared byte for byte", [(PROF, "    if found != [expectation.policy_attribute]:", "    if len(found) != 1:")]),
 ("X11 expected profile from the generic path", [(SVC, "        return _Loaded(decoded.prepared, policy, binding, expectation_for(policy))", "        return _Loaded(decoded.prepared, policy, binding, None)  # type: ignore[arg-type]")]),
 ("X12 v1 state finished (no CONFLICT)", [(P + "binding.py", "        if generation_enabled(record_policy, registry):\n            raise EngineError(ErrorCode.CONFLICT, LEGACY_CONFLICT)", "        if False:\n            raise EngineError(ErrorCode.CONFLICT, LEGACY_CONFLICT)")]),
]
TESTS = ["tests/integration/test_e7b2_adrb.py", "tests/integration/test_e7b1_policy_foundation.py",
         "tests/integration/test_e7b1_legacy_states.py", "tests/integration/test_service.py",
         "tests/integration/test_review_findings.py", "tests/unit/test_bindings.py"]
ONLY = set(sys.argv[1:]) or {m[0].split()[0] for m in M}
env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1", SIGNPORT_REQUIRE_LEGACY_ENGINE="1")
backup = os.environ.get("MUT_BACKUP") or tempfile.mkdtemp(prefix="signport-mut-")
shutil.rmtree(backup, ignore_errors=True); shutil.copytree(E + "/src", backup)
for name, edits in [m for m in M if m[0].split()[0] in ONLY]:
    texts, ok = {}, True
    for rel, old, new in edits:
        path = os.path.join(E, rel); text = texts.get(path) or open(path).read()
        if text.count(old) != 1:
            print(f"{name:58} NOT APPLIED (count={text.count(old)}: {old[:40]!r})", flush=True); ok = False; break
        texts[path] = text.replace(old, new)
    if ok:
        for path, text in texts.items():
            open(path, "w").write(text)
        t = time.time()
        r = subprocess.run([shutil.which("uv") or "uv", "run", "--locked", "pytest", "-q", "-x", "-p", "no:cacheprovider", *TESTS],
                           cwd=E, env=env, capture_output=True, text=True, timeout=1200)
        last = [l for l in r.stdout.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [r.stdout[-200:]]
        print(f"{name:58} {'DETECTED' if r.returncode else 'SURVIVED'} [{last[0].strip()}] {time.time()-t:.0f}s", flush=True)
    shutil.rmtree(E + "/src"); shutil.copytree(backup, E + "/src")
r = subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True)
print("src restored identical:", r.returncode == 0, flush=True)
