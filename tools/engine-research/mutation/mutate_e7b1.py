# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
P = S + "policies/icp_brasil/"
REG, ART, BUN, LPA, ST, BIND = P + "registry.py", P + "artifacts.py", P + "bundle.py", P + "lpa.py", P + "state.py", P + "binding.py"
SQL, MODEL, SVC = S + "persistence/sqlite.py", S + "state/model.py", S + "service.py"
M = [
 # registry
 ("P01 duplicate policy OID accepted", [(REG, "    if len(set(oids)) != len(oids):", "    if False:")]),
 ("P02 internal hash may equal the file hash", [(REG, "        if p.internal_hash == p.file_sha256:", "        if False:")]),
 ("P03 two generation entries for one contract id", [(REG, "            if p.contract_id in generation:", "            if False:")]),
 ("P04 expected attribute carries the FILE hash", [(REG, '"digest": bytes.fromhex(policy.internal_hash),', '"digest": bytes.fromhex(policy.file_sha256),')]),
 ("P05 expected attribute hash algorithm with NULL parameters", [(REG, '{"algorithm": "sha256", "parameters": None}', '{"algorithm": "sha256"}')]),
 ("P06 generation_enabled ignores the switch", [(REG, "    return entry is not None and entry.generation_enabled", "    return entry is not None")]),
 # artifacts
 ("P07 embedded policy hash not compared", [(ART, "    if len(embedded) != 32 or not hmac.compare_digest(embedded, computed):", "    if len(embedded) != 32:")]),
 ("P08 policy hash computed over signPolicyInfo only", [(ART, "    computed = hashlib.sha256(der[top[0].start : top[1].end]).digest()", "    computed = hashlib.sha256(der[top[1].start : top[1].end]).digest()")]),
 ("P09 PA file hash not compared with the registry", [(ART, "    if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), policy.file_sha256):", "    if False:")]),
 ("P10 PA internal hash not compared with the registry", [(ART, "    if not hmac.compare_digest(artifact.internal_hash, policy.internal_hash):", "    if False:")]),
 ("P11 mandated Filter/SubFilter not compared", [(ART, '    if mandated.get("Filter") != policy.pdf_filter or mandated.get("SubFilter") != policy.pdf_subfilter:', "    if False:")]),
 ("P12 indefinite DER length accepted", [(ART, '        raise ArtifactError("indefinite length is not DER")', "        length = 0")]),
 ("P13 trailing bytes accepted", [(ART, '        if node.end != len(self.data):\n            raise ArtifactError("trailing bytes after the DER value")', '        if False:\n            raise ArtifactError("trailing bytes after the DER value")')]),
 ("P14 LPA duplicate OID accepted", [(ART, "    if len(set(oids)) != len(oids):\n        raise ArtifactError(\"LPA lists the same policy OID twice\")", "    if False:\n        raise ArtifactError(\"LPA lists the same policy OID twice\")")]),
 ("P15 LPA version accepted", [(ART, "    if top and top[0].tag == _INTEGER:", "    if top and top[0].tag == _INTEGER and len(top) == 2:")]),
 ("P16 LPA digest not compared with the registry", [(ART, "        if not hmac.compare_digest(entry.digest, policy.file_sha256):", "        if False:")]),
 ("P17 ambiguous mandated entries accepted", [(ART, "    if len(found) > 1 and len(set(found)) > 1:", "    if False:")]),
 # bundle
 ("P18 unlisted files accepted", [(BUN, "    if unexpected:", "    if False:")]),
 ("P19 policy unknown to the registry accepted", [(BUN, '            if policy is None:\n                raise ConfigurationError("policy bundle contains a policy unknown to the registry")', "            if policy is None:\n                continue")]),
 ("P20 manifest hash not checked", [(BUN, "    if not hmac.compare_digest(manifest_sha256, expected_manifest_sha256):", "    if False:")]),
 ("P21 duplicate content accepted", [(BUN, "        if len({hashlib.sha256(d).digest() for d in out}) != len(out):", "        if False:")]),
 # LPA authentication
 ("P22 LPA messageDigest not compared", [(LPA, '        if not hmac.compare_digest(cast(bytes, _attribute(attrs, "message_digest")), digest):', "        if False:")]),
 ("P23 LPA signature not verified", [(LPA, "        key.verify(signature, signed_attrs_der, padding.PKCS1v15(), _DIGESTS[digest_name]())", "        pass")]),
 ("P24 LPA signer CNPJ not compared", [(LPA, "or not hmac.compare_digest(cnpjs[0], expected_cnpj):", ":")]),
 ("P25 LPA signer need not be a legal person", [(LPA, "    if sum(1 for o in others if o.type_id.dotted_string == PJ_RESPONSIBLE_OID) != 1:", "    if False:")]),
 ("P26 LPA signer certificate policy not checked", [(LPA, "    if not any(o.startswith(_SIGNATURE_POLICY_ARCS) for o in oids):", "    if False:")]),
 ("P27 LPA signer digitalSignature not required", [(LPA, "    if not key_usage.digital_signature:", "    if False:")]),
 ("P28 LPA signer EKU restrictions ignored", [(LPA, "    if not set(eku) & _ALLOWED_EKU:", "    if False:")]),
 ("P29 LPA signer anchors not restricted", [(LPA, "    restricted = _restricted(trust, anchors)", "    restricted = trust")]),
 ("P30 LPA nextUpdate with tolerance", [(LPA, "    if now > lpa.next_update:", "    if now > lpa.next_update + dt.timedelta(days=7):")]),
 ("P31 LPA signer path verdict ignored", [(LPA, "    if assessment.decision is Decision.VALID:", "    if True:")]),
 ("P32 distinct signer certificates accepted", [(LPA, "    if len(distinct) != 1:", "    if not distinct:")]),
 # state / acceptance / context
 ("P33 LPA rollback accepted", [(ST, '        if kind is UpdateKind.ROLLBACK:\n            raise PolicyStateError("LPA_ROLLBACK_DETECTED")', '        if False:\n            raise PolicyStateError("LPA_ROLLBACK_DETECTED")')]),
 ("P34 ambiguous LPA update accepted", [(ST, '        if kind is UpdateKind.AMBIGUOUS:\n            raise PolicyStateError("LPA_AMBIGUOUS_UPDATE")', '        if False:\n            raise PolicyStateError("LPA_AMBIGUOUS_UPDATE")')]),
 ("P35 unauthenticated LPA accepted", [(ST, "        if not auth.authenticated or auth.signer_certificate_sha256 is None:", "        if auth.signer_certificate_sha256 is None:")]),
 ("P36 acceptance without the exclusive lock", [(ST, "    with lock.exclusive():", "    with lock.shared():")]),
 ("P37 newer unaccepted LPA used", [(ST, "    if kind is UpdateKind.NEWER:", "    if False:")]),
 ("P38 outdated provisioning used", [(ST, "    if kind in (UpdateKind.ROLLBACK, UpdateKind.AMBIGUOUS):", "    if False:")]),
 ("P39 accepted LPA not re-authenticated at use", [(ST, "    if not auth.authenticated:\n        return PolicyContext(ContextStatus.NOT_AUTHENTICATED", "    if False:\n        return PolicyContext(ContextStatus.NOT_AUTHENTICATED")]),
 ("P40 policy revocation ignored", [(ST, "    if entry.revoked_at is not None and entry.revoked_at <= now:", "    if False:")]),
 ("P41 generation switch ignored", [(ST, "    if not policy.generation_enabled:", "    if False:")]),
 ("P42 completion ignores revocation/expiry", [(ST, '    only an unavailable context, a revocation or the end of the signing period does. Recovery of\n    an artifact already produced is a different decision and never destroys artifacts."""\n    if not context.available or context.lpa is None:\n        return context.reason\n    status = policy_status(policy, context.lpa, now)\n    if status is not PolicyStatus.ACTIVE:', '    only an unavailable context, a revocation or the end of the signing period does. Recovery of\n    an artifact already produced is a different decision and never destroys artifacts."""\n    if not context.available or context.lpa is None:\n        return context.reason\n    status = policy_status(policy, context.lpa, now)\n    if False:')]),
 # persistence
 ("P43 LPA acceptance MAC not verified", [(SQL, "        self._macs.verify(key_id, _LPA_LABEL, _canonical(doc), mac)", "        pass")]),
 ("P44 LPA acceptance CAS not checked", [(SQL, "            if stored != expected_sequence:", "            if False:")]),
 ("P45 LPA acceptance monotonicity not enforced in storage", [(SQL, '            if current is not None and from_rfc3339(str(current["u"])) >= acceptance.next_update:', "            if False:")]),
 ("P46 LPA key not counted as in use", [(SQL, "            if lpa is not None:\n                ids.add(str(lpa[\"k\"]))", "            if False:\n                ids.add(str(lpa[\"k\"]))")]),
 ("P47 rewrap does not re-tag the LPA state", [(SVC, "            self._repo.retag_lpa_acceptance()  # E7b.1: authenticated LPA state follows the active key", "            pass")]),
 ("P48 LPA state from another installation accepted", [(SQL, '        if doc["i"] != self._instance_id:\n            raise StateIntegrityError("LPA acceptance state belongs to another installation")', '        if False:\n            raise StateIntegrityError("LPA acceptance state belongs to another installation")')]),
 # state v2 and binding
 ("P49 v2 members not validated on decode", [(MODEL, '            if not isinstance(value, str) or not _PATTERNS[name].fullmatch(value):\n                raise StateIntegrityError(f"invalid policy binding member: {name}")\n        policy = PolicyBinding', '            pass\n        policy = PolicyBinding')]),
 ("P50 v2 schema accepted with the v1 member set", [(MODEL, "    expected = {SCHEMA: _KEYS, SCHEMA_V2: _KEYS_V2}", "    expected = {SCHEMA: _KEYS, SCHEMA_V2: _KEYS}")]),
 ("P51 v1 legacy state finalized when generation is enabled", [(BIND, "        if generation_enabled(record_policy, registry):\n            raise EngineError(ErrorCode.CONFLICT, LEGACY_CONFLICT)", "        if False:\n            raise EngineError(ErrorCode.CONFLICT, LEGACY_CONFLICT)")]),
 ("P52 state policy not compared with the record", [(BIND, "    if binding.policy_id != record_policy:", "    if False:")]),
 ("P53 state identity not compared with the registry", [(BIND, "    if identity != frozen:", "    if False:")]),
 ("P54 frozen policy attribute not recomputed", [(BIND, "    verify_frozen_policy_attribute(decoded.prepared.signed_attrs_der, entry)\n", "")]),
 ("P55 incompatible generation profile accepted", [(BIND, "    if binding.generation_profile not in COMPATIBLE_GENERATION_PROFILES:", "    if False:")]),
 ("P56 v2 finalized while generation is disabled", [(BIND, "    if not entry.generation_enabled:\n        raise EngineError(ErrorCode.CONFLICT, GENERATION_DISABLED_CONFLICT)", "    if False:\n        raise EngineError(ErrorCode.CONFLICT, GENERATION_DISABLED_CONFLICT)")]),
 ("P57 completion and recovery skip the policy binding", [(SVC, "        check_state_policy(r.policy, decoded)  # E7b.1: v1 legacy / v2 policy binding (D-06, E-1)\n", "")]),
 ("P58 frozen attribute compared by presence only", [(BIND, "    if len(found) != 1 or found[0] != expected_policy_attribute(policy):", "    if len(found) != 1:")]),
]
TESTS = ["tests/integration/test_e7b1_policy_foundation.py", "tests/integration/test_e7b1_legacy_states.py", "tests/unit/test_bindings.py"]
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
