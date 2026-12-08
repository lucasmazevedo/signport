# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery E7c (normative validation; development tool, not shipped). Run through
# run_battery.sh in an isolated worktree. M-C01..M-C18 come from the plan (§16); N01.. are the
# properties added during E7c. Each mutant is applied only if its anchor occurs exactly once.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
EV, HOLD = S + "policies/icp_brasil/evaluator.py", S + "policies/icp_brasil/holder.py"
VS, SIG = S + "validation/service.py", S + "validation/signatures.py"
POL, REP = S + "validation/policy.py", S + "validation/report.py"
M = [
 ("C01 policy passed without checking the hash", [(EV, "    if not hmac.compare_digest(pid.hash_value, bytes.fromhex(policy.internal_hash)):", "    if False:")]),
 ("C02 file hash accepted", [(EV, "    if not hmac.compare_digest(pid.hash_value, bytes.fromhex(policy.internal_hash)):", "    if not (hmac.compare_digest(pid.hash_value, bytes.fromhex(policy.internal_hash)) or hmac.compare_digest(pid.hash_value, bytes.fromhex(policy.file_sha256))):")]),
 ("C03 OID compared by prefix", [(EV, "    policy = by_oid(pid.oid, entries)  # exact OID match, never a prefix", "    policy = next((p for p in entries if pid.oid.startswith(p.oid) or p.oid.startswith(pid.oid)), None)")]),
 ("C04 duplicated attribute accepted", [(EV, "        if len(found) != 1 or len(found[0].values) != 1:\n            raise ValueError(\"duplicated or multi-valued sigPolicyId\")", "        found = found[:1]"), (EV, "    if len(oids) != len(set(oids)) or any(len(a.values) != 1 for a in values):", "    if False:")]),
 ("C05 signingTime accepted", [(EV, "    if present & set(policy.forbidden_signed_attributes):", "    if present & (set(policy.forbidden_signed_attributes) - {\"1.2.840.113549.1.9.5\"}):")]),
 ("C06 /Filter ignored", [(EV, "        data.dictionary.get(\"/Filter\") != \"/\" + policy.pdf_filter\n        or ", "        ")]),
 ("C07 anchor outside the policy accepted", [(EV, "    elif not any(hmac.compare_digest(certificate.anchor_sha256, a) for a in policy.trust_anchors):", "    elif False:")]),
 ("C08 1.1 evaluated as 1.3", [(EV, "    if Support.VALIDATION not in policy.support:", "    if False:")]),
 ("C09 revoked policy accepted", [(EV, "    if _revoked_at(policy, context, tref) is not None:\n        return RuleResult(name, Check.indeterminate(POLICY_REVOKED))", "    pass"), (EV, "    if status is PolicyStatus.REVOKED:\n        return RuleResult(name, Check.indeterminate(POLICY_REVOKED))", "    pass")]),
 ("C10 expired LPA accepted", [(EV, "            return RuleResult(name, Check.indeterminate(code))", "            return RuleResult(name, Check.passed() if context.reason == \"LPA_EXPIRED\" else Check.indeterminate(code))")]),
 ("C11 policy approval promotes indeterminate", [(EV, "    for status in (CheckStatus.FAILED, CheckStatus.INDETERMINATE):", "    for status in (CheckStatus.FAILED,):")]),
 ("C12 nonRepudiation required by the ICP profile", [(POL, "    name=\"icp-brasil\",\n    key_usage=frozenset({\"digital_signature\"}),", "    name=\"icp-brasil\",\n    key_usage=frozenset({\"digital_signature\", \"non_repudiation\"}),")]),
 ("C13 CPF read from the CN", [(HOLD, "    if not pf:\n        return HolderIdentity(HolderStatus.NOT_PF)", "    if not pf:\n        import re as _re\n        from cryptography import x509 as _x\n        _m = _re.search(r\"[0-9]{11}\", _x.load_der_x509_certificate(certificate_der).subject.rfc4514_string())\n        return HolderIdentity(HolderStatus.PF_CPF, _m.group(0)) if _m else HolderIdentity(HolderStatus.NOT_PF)")]),
 ("C14 PJ responsible CPF taken as the holder's", [(HOLD, "    pf = [v for oid, v in others if oid == PF_OID]\n    if any(oid in _PJ_OIDS for oid, _ in others):", "    pf = [v for oid, v in others if oid in (PF_OID, PJ_RESPONSIBLE_OID)]\n    if False:")]),
 ("C15 check digits not checked", [(HOLD, "    if not check_digits_valid(cpf):", "    if False:")]),
 ("C16 expected_policy ignored", [(VS, "        normative.Expectation(expected_policy) if expected_policy is not None and is_expected_target else None", "        None")]),
 ("C17 signing period not checked", [(EV, "    results.append(_period(policy, tref))", "    pass")]),
 ("C18 only the first signature evaluated", [(VS, "                _signature_result(\n                    a,\n                    names[i],", "                _signature_result(\n                    a if i == 0 else __import__(\"dataclasses\").replace(a, policy_input=None),\n                    names[i],")]),
 ("N01 ICP profile never selected", [(SIG, "        return ICP_BRASIL_PROFILE\n    return base", "        return base\n    return base")]),
 ("N02 dictionary read although the structure failed", [(SIG, "    data = normative.capture(sig, dictionary_trusted=a.structure.passed)", "    data = normative.capture(sig, dictionary_trusted=True)")]),
 ("N03 format-1 report presented as format 2", [(REP, "                report_format=REPORT_FORMAT if current else LEGACY_REPORT_FORMAT,", "                report_format=REPORT_FORMAT,")]),
 ("N04 declared time after Tref accepted", [(EV, "    if tdec > tref:", "    if False:")]),
 ("N05 declared time outside the certificate validity accepted", [(EV, "    if not signer.not_valid_before_utc <= tdec <= signer.not_valid_after_utc:", "    if False:")]),
 ("N06 absent /M approved", [(EV, "        return RuleResult(name, Check.indeterminate(POLICY_DECLARED_TIME_ABSENT))", "        return RuleResult(name, Check.passed())")]),
 ("N07 trust anchor of an unvalidated path", [(EV, "    if certificate.anchor_sha256 is None:\n        results.append(RuleResult(RuleName.TRUST_ANCHOR, Check.indeterminate(POLICY_TRUST_NOT_EVALUATED)))", "    if certificate.anchor_sha256 is None:\n        results.append(RuleResult(RuleName.TRUST_ANCHOR, Check.passed()))")]),
 ("N08 CA certificate accepted as signer", [(EV, "    if constraints is not None and constraints.ca:\n        return RuleResult(name, Check.failed(POLICY_CERTIFICATE_PROFILE))", "    pass")]),
 ("N09 CPF emitted for a malformed identification", [(VS, "        if holder.status is HolderStatus.PF_CPF and holder.cpf is not None:", "        if holder.cpf is not None or holder.status is not HolderStatus.NOT_PF:")]),
 ("N10 signingCertificateV2 hash not compared", [(EV, "        if not hmac.compare_digest(cast(bytes, cert_id[\"cert_hash\"].native), expected):", "        if False:")]),
 ("N11 algorithm not checked", [(EV, "    if key_family != family or algorithm not in allowed or bits < allowed[algorithm]:", "    if False:")]),
 # E7c security review (M1, L1, L2, L3)
 ("N13 CMS digest not paired with the algorithm", [(EV, "    if digest not in digests:  # unknown algorithm or a digest it is not paired with", "    if False:")]),
 ("N14 key family not compared with the algorithm", [(EV, "    if key_family != family or algorithm not in allowed", "    if algorithm not in allowed")]),
 ("N15 string /Filter taken as a name", [(EV, "    if name in (\"/Filter\", \"/SubFilter\") and not isinstance(value, generic.NameObject):", "    if False:")]),
 ("N16 BER sigPolicyId accepted", [(EV, "    if parsed.dump(force=True) != value:  # BER or non-minimal encodings are not DER", "    if False:")]),
 ("N12 forbidden dictionary entries ignored", [(EV, "    if data.forbidden_entries:", "    if False:")]),
 # E7c external review (REV-01..REV-05)
 ("R01 present incompatible EKU only diagnosed", [(EV, "        # [N] RFC 5280 §4.2.1.12: a present EKU limits the certificate to the purposes it lists;\n        # none of them covers signing documents, so the policy is never approved.\n        return RuleResult(name, Check.failed(POLICY_CERTIFICATE_PROFILE))", "        # [N] RFC 5280 §4.2.1.12: a present EKU limits the certificate to the purposes it lists;\n        # none of them covers signing documents, so the policy is never approved.\n        pass")]),
 ("R02 holder minimum length back to 19", [(HOLD, "    if text is None or not _MIN_PF_LENGTH <= len(text) <= _MAX_PF_LENGTH:", "    if text is None or not _BIRTH + _CPF <= len(text) <= _MAX_PF_LENGTH:")]),
 ("R03 RG zeros with issuer accepted", [(HOLD, "    if rg == \"0\" * _RG and issuer:", "    if False:")]),
 ("R04 NIS not checked", [(HOLD, " or not set(cpf) <= _DIGITS or not set(nis) <= _DIGITS:", " or not set(cpf) <= _DIGITS:")]),
 ("R05 unknown foreign OID not applicable", [(EV, "        check = Check.indeterminate(POLICY_UNKNOWN)\n        return evidence(check, (RuleResult(RuleName.IDENTIFIER, check),))", "        check = Check.indeterminate(POLICY_UNKNOWN) if pid.oid.startswith(\"2.16.76.1.7.\") else Check(CheckStatus.NOT_APPLICABLE, POLICY_UNKNOWN)\n        return evidence(check, (RuleResult(RuleName.IDENTIFIER, check),))")]),
 ("R06 Ed448 SHA-512 accepted", [(EV, "    \"1.3.101.113\": (\"ed448\", frozenset({_SHAKE256_LEN})),", "    \"1.3.101.113\": (\"ed448\", frozenset({_SHAKE256_LEN, _SHA512})),")]),
 ("R07 EdDSA digest parameters not checked", [(EV, "        if data.signature_parameters != b\"\" or data.digest_parameters != _EDDSA_DIGEST_PARAMETERS[digest]:", "        if False:")]),
 ("R08 prehash treated as allowed", [(EV, "    if algorithm in _EDDSA_PREHASH and algorithm in allowed:\n        return RuleResult(name, Check.indeterminate(POLICY_ALGORITHM_UNSUPPORTED))", "    pass")]),
 ("R09 uncaptured EdDSA parameters treated as absent", [(EV, "        if data.signature_parameters is None or data.digest_parameters is None:", "        if False:")]),
]
TESTS = ["tests/unit/test_e7c_evaluator.py", "tests/unit/test_e7c_holder.py", "tests/unit/test_e7c_trust_bundle.py",
         "tests/integration/test_e7c_normative_validation.py", "tests/integration/test_validation_reports.py",
         "tests/integration/test_multi_signature_validation.py", "tests/unit/test_validation_report.py"]
ONLY = set(sys.argv[1:]) or {m[0].split()[0] for m in M}
env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1", SIGNPORT_REQUIRE_LEGACY_ENGINE="1")
backup = os.environ.get("MUT_BACKUP") or tempfile.mkdtemp(prefix="signport-mut-")
shutil.rmtree(backup, ignore_errors=True); shutil.copytree(E + "/src", backup)
started = time.time()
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
                           cwd=E, env=env, capture_output=True, text=True, timeout=1800)
        last = [l for l in r.stdout.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [r.stdout[-200:]]
        failing = [l for l in r.stdout.splitlines() if l.startswith("FAILED") or l.startswith("ERROR")][:1]
        print(f"{name:58} {'DETECTED' if r.returncode == 1 else 'SURVIVED' if r.returncode == 0 else f'RC{r.returncode}'} "
              f"[{last[0].strip()}] {failing[0][:110] if failing else ''} {time.time()-t:.0f}s", flush=True)
    shutil.rmtree(E + "/src"); shutil.copytree(backup, E + "/src")
r = subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True)
print("src restored identical:", r.returncode == 0, f"total {time.time()-started:.0f}s", flush=True)
