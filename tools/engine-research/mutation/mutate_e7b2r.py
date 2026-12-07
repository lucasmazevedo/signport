# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery E7B2-R02/R04 (normative checkpoint, publication authorization;
# development tool, not shipped). Run through run_battery.sh in an isolated worktree.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
SQL, SVC = S + "persistence/sqlite.py", S + "service.py"
M = [
 # R02 — normative acceptance checkpoint
 ("C01 checkpoint never written", [(SQL, "            (_CHECKPOINT_META_KEY, json.dumps({\"doc\": checkpoint, \"mac\": tag.hex()}, sort_keys=True)),", "            (\"unused\", json.dumps({\"doc\": checkpoint, \"mac\": tag.hex()}, sort_keys=True)),")]),
 ("C02 checkpoint not verified", [(SQL, "            self._verify_checkpoint(conn, doc)", "            pass")]),
 ("C03 missing checkpoint accepted", [(SQL, "            raise StateIntegrityError(\"normative checkpoint is missing\")", "            return")]),
 ("C04 checkpoint MAC not verified", [(SQL, "        self._macs.verify(catalog[\"k\"], _CHECKPOINT_LABEL, _canonical(doc), mac)", "        pass")]),
 ("C05 checkpoint not compared with the catalog", [(SQL, "        if doc != self._checkpoint_doc(catalog):", "        if False:")]),
 ("C06 catalog digest not bound", [(SQL, "            \"c\": hashlib.sha256(_canonical(catalog)).hexdigest(),", "            \"c\": \"\",")]),
 ("C07 LPA sequence not bound", [(SQL, "            \"n\": 0 if lpa is None else lpa[\"n\"],", "            \"n\": 0,")]),
 ("C08 earlier catalog format accepted after migration", [(SQL, "        elif not upgrading:", "        elif False:")]),
 ("C09 earlier catalog next to a checkpoint accepted", [(SQL, "        elif has_checkpoint:  # an earlier catalog", "        elif False:  # an earlier catalog")]),
 ("C10 upgrade allowed in every read", [(SQL, "    def _verify_catalog(self, conn: sqlite3.Connection, *, upgrading: bool = False)", "    def _verify_catalog(self, conn: sqlite3.Connection, *, upgrading: bool = True)")]),
 ("C11 lost catalog with checkpoint taken as new install", [(SQL, "            used = has_checkpoint or any(", "            used = any(")]),
 ("C12 checkpoint installation not bound", [(SQL, "            \"i\": self._instance_id,\n            \"k\": catalog[\"k\"],", "            \"i\": \"\",\n            \"k\": catalog[\"k\"],")]),
 # R04 — durable publication authorization
 ("A01 completion records no authorization", [(SVC, "            authorized = self._repo.authorize_publication(\n                pid, token=token, authorization=authorization, deadline=record.expires_at + self._grace()\n            )", "            authorized = claimed")]),
 ("A02 commit without authorization", [(SQL, "                raise EngineError(ErrorCode.CONFLICT, \"No publication authorization for this artifact.\")", "                pass")]),
 ("A03 committed artifact not compared with the authorization", [(SQL, "                or (auth.artifact_ref, auth.artifact_sha256, auth.artifact_size)\n                != (artifact.ref, artifact.sha256, artifact.size)", "                or False")]),
 ("A04 authorization attempt not compared with the claim", [(SQL, "                or auth.attempt_id != rec.completion_attempt_id\n                or auth.completion_binding != rec.completion_binding\n                or auth.lease_owner", "                or auth.lease_owner")]),
 ("A05 authorization not fenced", [(SQL, "            self._require_fence(rec, token, now, deadline)\n            auth = authorization", "            auth = authorization")]),
 ("A06 authorization version not checked", [(SQL, "                or auth.state_version != rec.state_version + 1", "                or False")]),
 ("A07 authorization MAC not verified", [(SQL, "        self._macs.verify(\n            row[\"mac_key_id\"],\n            _AUTHORIZATION_LABEL,\n            _canonical({\"i\": self._instance_id, \"d\": row[\"document\"]}),\n            row[\"mac\"],\n        )", "        pass")]),
 ("A08 authorization not cross-checked with the event chain", [(SQL, "            or auth.state_version != events[\"seq\"]", "            or False")]),
 ("A09 removed authorization taken as none", [(SQL, "        if row is None and events is None:\n            return None", "        if row is None:\n            return None")]),
 ("A10 recovery re-decides the normative context (R04 defect)", [(SVC, "        signature = verify_signed_artifact(\n            loaded.prepared, region, signed, expected_signature_sha256=None, expectation=loaded.expectation\n        )\n", "        signature = verify_signed_artifact(\n            loaded.prepared, region, signed, expected_signature_sha256=None, expectation=loaded.expectation\n        )\n        await self._require_normative(loaded, self._clock.now())\n")]),
 ("A11 recovery ignores the authorization content", [(SVC, "        self._reconcilable(record, auth, signed)", "        pass")]),
 ("A12 normative rollback behind the authorization ignored", [(SVC, "            or accepted.sequence < auth.lpa_sequence", "            or False")]),
 ("A13 external signature hash not compared at recovery", [(SVC, "        if hashlib.sha256(signature).hexdigest() != auth.signature_sha256:", "        if False:")]),
 ("A14 policy identity not compared at recovery", [(SVC, "            auth.policy_internal_id != loaded.policy.internal_id", "            False")]),
 ("A15 rewrap does not re-authenticate the authorization", [(SQL, "            if auth is not None:\n                self._write_authorization(conn, auth)\n            return self._transition(", "            return self._transition(")]),
 # A16 EQUIVALENT: the authorization is MACed with the same active key as its own
 # "publication_authorized" event (one transaction) and rewrap rewrites both together, so its key
 # is always among the event-chain keys already counted; kept as defence in depth.
 ("A16 authorization key not counted as in use", [(SQL, "            ids |= {r[0] for r in conn.execute(\"SELECT DISTINCT mac_key_id FROM publication_authorizations\")}", "            pass")]),
 ("A17 lost lease at authorization does not return the existing result", [(SVC, "            return self._lease_lost(pid, binding)\n        token = FencingToken", "            raise EngineError(ErrorCode.SERVICE_UNAVAILABLE, \"lost\")\n        token = FencingToken")]),
 # A18 EQUIVALENT: without the existence check, reading the missing artifact in _verified_artifact
 # raises an error recovery already catches: same outcome (nothing adopted); kept to avoid the read.
 ("A18 recovery adopts without an existing artifact check", [(SVC, "                if auth is None or not self._blobs.exists(auth.artifact_ref):", "                if auth is None:")]),
]
TESTS = ["tests/integration/test_e7b2_rollback_publication.py", "tests/integration/test_e7b2_adrb.py",
         "tests/integration/test_e7b1_policy_foundation.py", "tests/integration/test_e7b1_legacy_states.py",
         "tests/integration/test_migration_v2.py", "tests/integration/test_review_findings.py",
         "tests/integration/test_service.py", "tests/integration/test_failures.py"]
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
                           cwd=E, env=env, capture_output=True, text=True, timeout=1800)
        last = [l for l in r.stdout.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [r.stdout[-200:]]
        print(f"{name:58} {'DETECTED' if r.returncode else 'SURVIVED'} [{last[0].strip()}] {time.time()-t:.0f}s", flush=True)
    shutil.rmtree(E + "/src"); shutil.copytree(backup, E + "/src")
r = subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True)
print("src restored identical:", r.returncode == 0, flush=True)
