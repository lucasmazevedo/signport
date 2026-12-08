# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
SQL, SVC, VSVC, REP, SIGS, ENV = (S + "persistence/sqlite.py", S + "service.py", S + "validation/service.py",
                                  S + "validation/report.py", S + "validation/signatures.py", S + "crypto/envelope.py")
M = [
 ("B01 AAD omits the document hash", [(SVC, "instance_id, row.validation_id, (row.artifact_sha256, row.status.value, to_rfc3339(row.created_at))", "instance_id, row.validation_id, (row.status.value, to_rfc3339(row.created_at))")]),
 ("B02 AAD omits the installation", [(SVC, "        instance_id, row.validation_id, (row.artifact_sha256,", "        \"00000000-0000-0000-0000-000000000000\", row.validation_id, (row.artifact_sha256,")]),
 ("B03 validation row MAC not verified", [(SQL, 'if not hmac.compare_digest(self._validation_mac(r["mac_key_id"], row), r["row_mac"]):', "if False:")]),
 ("B04 row MAC omits the envelope hash", [(SQL, '"e": hashlib.sha256(envelope).hexdigest() if envelope is not None else None,', '"e": None,')]),
 ("B05 retention removal not distinguished", [(VSVC, "if row.report_removed_at is not None:  # intentional", "if False:  # intentional")]),
 ("B06 report/metadata consistency not checked", [(VSVC, "            if not consistent:", "            if False:")]),
 ("B07 rewrap skips MAC-only rows (tombstones)", [(SQL, '"SELECT validation_id FROM validations WHERE mac_key_id != ?1 "', '"SELECT validation_id FROM validations WHERE 0 AND mac_key_id != ?1 "')]),
 ("B07b rewrap skips every validation report", [(SQL, '"SELECT validation_id FROM validations WHERE mac_key_id != ?1 "', '"SELECT validation_id FROM validations WHERE 0 AND (mac_key_id != ?1 "'), (SQL, '"OR (report_key_id IS NOT NULL AND report_key_id != ?1) ORDER BY validation_id LIMIT ?2"', '"OR (report_key_id IS NOT NULL AND report_key_id != ?1)) ORDER BY validation_id LIMIT ?2"')]),
 ("B08 key usage ignores validation reports", [(SQL, '"SELECT DISTINCT report_key_id FROM validations WHERE report_key_id IS NOT NULL"', '"SELECT DISTINCT report_key_id FROM validations WHERE 0"'), (SQL, 'conn.execute("SELECT DISTINCT mac_key_id FROM validations")', 'conn.execute("SELECT DISTINCT mac_key_id FROM validations WHERE 0")')]),
 ("B09 migration skips validation-report counters", [(SQL, "if (kid, purpose.value) not in have:", "if (kid, purpose.value) not in have and purpose.value != 'validation-report':")]),
 # B10 re-anchored at E7B2-R02 (the label table is now one entry per line).
 ("B10 catalog v2 under the v1 label", [(SQL, '    2: b"key-catalog\\x00v2\\x00",', '    2: b"key-catalog\\x00",')]),
 ("B11 newer schema accepted", [(SQL, "if applied and max(applied) > len(MIGRATIONS):", "if False:")]),
 ("B12 migration under the shared lock", [(SVC, "        with lock.exclusive():\n            repo = open_repository()", "        with lock.shared():\n            repo = open_repository()")]),
 ("B13 document without signatures not invalid", [(VSVC, "        return Decision.INVALID  # D5", "        return Decision.INDETERMINATE  # D5")]),
 ("B14 expected policy approved before E7", [(VSVC, "policy = Check.indeterminate(POLICY_NOT_EVALUATED)", "policy = Check.passed()")]),
 ("B15 expected certificate ignored", [(VSVC, "        expected_certificate_sha256 is not None\n        and is_expected_target\n", "        False\n        and is_expected_target\n")]),
 ("B16 timeout not reported as failed", [(VSVC, "        except (ValidationExecutionError, TimeoutError):\n            assessed = None", "        except ValidationExecutionError:\n            assessed = None")]),
 ("B17 invalid field names not substituted", [(REP, "if _SHORT_TEXT.fullmatch(name) and name not in out:", "if True:")]),
 ("B18 missing signer accepted", [(VSVC, "    if a.signer_certificate_sha256 is None:", "    if False:")]),
 ("B19 retention cutoff ignored", [(SVC, "created_before=report_cutoff", "created_before=now + dt.timedelta(days=36500)")]),
 ("B20 reports sealed under the state purpose", [(ENV, "            return Purpose.VALIDATION_REPORT", "            return Purpose.STATE")]),
 ("B22 external signer integrity approved", [(SIGS, "integrity=Check.indeterminate(SIGNER_CERTIFICATE_EXTERNAL),", "integrity=Check.passed(),")]),
 ("B23 catalog upgrade not detected", [(SQL, 'if doc is None or doc["a"] != keyring.active_key_id or doc["v"] != _CATALOG_FORMAT:', 'if doc is None or doc["a"] != keyring.active_key_id:'), (SQL, "        return current and wanted <= have", "        return current")]),
 ("B24 unknown P0 code passes through", [(REP, '        raise ValueError(f"internal code {code!r} has no P0 mapping") from None', "        return code")]),
 ("B25 catalog upgrade outside the migration transaction", [(SQL, "            if migrated:  # the only place where an earlier catalog format is upgraded (format 4)\n                self._sync_in(conn, self._keyring, now, upgrading=True)", "            if False:\n                self._sync_in(conn, self._keyring, now, upgrading=True)")]),
 ("B26 tombstones kept only as long as reports", [(SVC, "seconds=self._s.validation_tombstone_retention_seconds", "seconds=self._s.validation_retention_seconds")]),
 ("B27 signature timestamp reported as not applicable", [(SIGS, "        checks[\"timestamp\"] = Check.indeterminate(TIMESTAMP_NOT_EVALUATED)", "        pass")]),
 ("B28 document timestamps not handled", [(SIGS, 'elif a.is_timestamp:', "elif False:")]),
 ("B29 validation context not sealed", [(REP, '"context": self.context.encode() if self.context is not None else None,', '"context": None,')]),
]
TESTS = ["tests/unit/test_validation_report.py", "tests/integration/test_validation_reports.py",
         "tests/integration/test_migration_v2.py", "tests/unit/test_keys.py", "tests/unit/test_envelope.py",
         "tests/integration/test_service.py", "tests/integration/test_review_findings.py",
         "tests/integration/test_e7b1_legacy_states.py",  # E7b: upgrade of E6 (format 2) catalogs
         "tests/integration/test_e7c_normative_validation.py"]  # E7c: B14 (unreachable fail-closed branch)
ONLY = set(sys.argv[1:]) or {m[0].split()[0] for m in M}
env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1", SIGNPORT_REQUIRE_LEGACY_ENGINE="1")
backup = os.environ.get("MUT_BACKUP") or tempfile.mkdtemp(prefix="signport-mut-")
shutil.rmtree(backup, ignore_errors=True); shutil.copytree(E + "/src", backup)
for name, edits in [m for m in M if m[0].split()[0] in ONLY]:
    texts, ok = {}, True
    for rel, old, new in edits:
        path = os.path.join(E, rel); text = texts.get(path) or open(path).read()
        if text.count(old) != 1:
            print(f"{name:52} NOT APPLIED (count={text.count(old)}: {old[:40]!r})", flush=True); ok = False; break
        texts[path] = text.replace(old, new)
    if ok:
        for path, text in texts.items():
            open(path, "w").write(text)
        t = time.time()
        r = subprocess.run([shutil.which("uv") or "uv", "run", "--locked", "pytest", "-q", "-x", "-p", "no:cacheprovider", *TESTS],
                           cwd=E, env=env, capture_output=True, text=True, timeout=1200)
        last = [l for l in r.stdout.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [r.stdout[-200:]]
        print(f"{name:52} {'DETECTED' if r.returncode else 'SURVIVED'} [{last[0].strip()}] {time.time()-t:.0f}s", flush=True)
    shutil.rmtree(E + "/src"); shutil.copytree(backup, E + "/src")
r = subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True)
print("src restored identical:", r.returncode == 0, flush=True)
