# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy
S = "src/signport_engine/"
M = [
 ("N01 REV-03 get() without read snapshot", S+"persistence/sqlite.py",
  "        with self._read() as conn, _db_errors():\n            return self._load(conn, preparation_id)[0]",
  "        conn = self._connect()\n        try:\n            return self._load(conn, preparation_id)[0]\n        finally:\n            conn.close()"),
 ("N02 REV-02 id re-bound to other material", S+"persistence/sqlite.py", 'if row["fingerprint"] != fp:', "if False:"),
 ("N03 REV-02 historic reuse under other id", S+"persistence/sqlite.py", "if fp in by_fp:", "if False:"),
 ("N04 REV-02 nonce counter MAC not verified", S+"persistence/sqlite.py", 'current = int(row["next_counter"])\n                self._macs.verify(', 'current = int(row["next_counter"])\n                (lambda *a: None)('),
 ("N05 REV-06 fence ignores state_version", S+"persistence/sqlite.py", "and rec.state_version == token.state_version", ""),
 ("N06 REV-06 fence ignores lease expiry", S+"persistence/sqlite.py", "and now < rec.lease_expires_at", ""),
 ("N07 REV-09 unlimited takeover", S+"persistence/sqlite.py", "if now >= deadline:  # no indefinite takeover (REV-09)", "if False:"),
 ("N08 REV-05 recovery ignores binding", S+"service.py", "if recovered != record.completion_binding:", "if False:"),
 ("N09 REV-05 CMS RSA not verified", S+"cms/bindings.py", "        verify_raw_rsa_signature(\n", "        (lambda *a: None)(\n"),
 ("N10 REV-05 CMS signed attrs not compared", S+"cms/bindings.py", 'if info["signed_attrs"].untag().dump() != prepared.signed_attrs_der:', "if False:"),
 ("N11 REV-13 field ByteRange not compared", S+"pdf/signature_field.py", "if byte_range != [0, start, end, len(pdf) - end]:", "if False:"),
 ("N12 REV-07 prepared_blob reference ignored", S+"persistence/sqlite.py", 'if conn.execute("SELECT 1 FROM preparations WHERE prepared_blob = ?", (relpath,)).fetchone():', "if False:"),
 ("N13 REV-07 create ignores vanished intent", S+"persistence/sqlite.py", "if cur.rowcount != 1:\n                    raise EngineError(ErrorCode.SERVICE_UNAVAILABLE, \"Preparation raced", "if False:\n                    raise EngineError(ErrorCode.SERVICE_UNAVAILABLE, \"Preparation raced"),
 ("N14 REV-01 rewrap bumps unchanged rows", S+"persistence/sqlite.py", "if unchanged:  # REV-01", "if False:  # REV-01"),
 ("N15 REV-10 retire without usage check", S+"service.py", "if key_id in self.key_ids_in_use():", "if False:"),
 ("N16 REV-08 fast path not durable", S+"storage/blobs.py", "            self._require_same(final, kind, aad, digest)\n            self.ensure_durable(relpath)\n", "            self._require_same(final, kind, aad, digest)\n"),
 ("N17 REV-10 shared lock disabled", S+"locking.py", 'return self._hold(fcntl.LOCK_SH, "Engine maintenance in progress")', "return contextlib.nullcontext()"),
 ("N18 REV-14 pyhanko version not checked", S+"service.py", "if not is_compatible_pyhanko(pyhanko_version):", "if False:"),
 ("N19 REV-14 keyring mapping mutable", S+"crypto/keys.py", "MappingProxyType({k: bytes(v) for k, v in keys.items()})", "keys"),
 ("N20 REV-14 non-canonical base64 accepted", S+"crypto/keys.py", 'if len(raw) != KEY_BYTES or base64.urlsafe_b64encode(raw).decode().rstrip("=") != body:', "if len(raw) != KEY_BYTES:"),
 ("N21 REV-14 keys missing from keyring ignored", S+"persistence/sqlite.py", "        if missing:\n", "        if False:\n"),
 ("N22 REV-14 read_artifact decrypts twice", S+"service.py", "            return self._existing(record)[1]", "            self._existing(record)\n            return self._existing(record)[1]"),
 ("N23 REV-12 retention removal not distinguished", S+"service.py", "if record.artifact_removed_at is not None:", "if False:"),
 ("N24 REV-02 subkeys not installation-bound", S+"crypto/keys.py", 'salt = b"signport-engine/keyring/v2\\x00" + self._instance.encode("ascii")', 'salt = b"signport-engine/keyring/v2\\x00"'),
 ("N25 fork: inherited nonce blocks reused", S+"crypto/envelope.py", "if os.getpid() != self._pid:", "if False:"),
 ("N26 outdated keyring: retired active key used", S+"service.py", "if registry.get(self._keyring.active_key_id, None) is not None:", "if False:"),
 ("N27 outdated keyring: new keys ignored", S+"service.py", "            if unknown:\n", "            if False:\n"),
 ("N28 startup sync outside the lock", S+"service.py", "    with lock.shared():  # never races", "    with contextlib.nullcontext():  # never races"),
 ("N29 REV-15 catalog entries not compared", S+"persistence/sqlite.py", 'or doc.get("e") != entries', "or False"),
 ("N30 REV-15/18 catalog counters not compared", S+"persistence/sqlite.py", 'or doc.get("c") != counters', "or False"),
 ("N31 REV-15 catalog MAC not verified", S+"persistence/sqlite.py", 'self._macs.verify(mac_key, b"key-catalog\\x00", _canonical(doc), mac)', "pass"),
 ("N32 REV-15 missing catalog accepted", S+"persistence/sqlite.py", 'raise StateIntegrityError("key catalog is missing")', "return None"),
 ("N33 REV-17 generation not compared", S+"service.py", "or state.generation != self._generation", "or False"),
 ("N34 REV-16 maintenance skips freshness", S+"service.py", "with self._lock.exclusive():\n            self._require_current()", "with self._lock.exclusive():\n            pass"),
 ("N35 REV-17 registry mutated under shared lock", S+"service.py", "with lock.exclusive():\n            repo.sync_key_registry", "with lock.shared():\n            repo.sync_key_registry"),
 ("N36 REV-19 lease not clamped to deadline", S+"persistence/sqlite.py", "lease_until = min(lease_until or now + (lease or dt.timedelta()), deadline)", "lease_until = lease_until or now + (lease or dt.timedelta())"),
 ("N37 REV-19 deadline not checked at commit", S+"persistence/sqlite.py", "and (deadline is None or now < deadline)", "and True"),
 ("N38 REV-19 claim time read before the lock", S+"persistence/sqlite.py", "        with self._tx() as conn, _db_errors():\n            now = now or self._clock.now()\n            lease_until", "        now = now or self._clock.now()\n        with self._tx() as conn, _db_errors():\n            lease_until"),
 ("N39 REV-18 missing counter restarts at 0", S+"persistence/sqlite.py", 'raise StateIntegrityError("nonce counter is missing")', 'return 0'),
 ("N40 mark_failed time read before the lock", S+"persistence/sqlite.py", "        with self._tx() as conn, _db_errors():\n            now = now or self._clock.now()\n            rec, prev = self._load(conn, preparation_id)\n            self._require_fence(rec, token, now, deadline)\n            return self._transition(\n                conn,\n                rec,\n                prev,\n                to=PreparationStatus.FAILED", "        now = now or self._clock.now()\n        with self._tx() as conn, _db_errors():\n            rec, prev = self._load(conn, preparation_id)\n            self._require_fence(rec, token, now, deadline)\n            return self._transition(\n                conn,\n                rec,\n                prev,\n                to=PreparationStatus.FAILED"),
 ("N41 mark_failed ignores the deadline", S+"persistence/sqlite.py", "            self._require_fence(rec, token, now, deadline)\n            return self._transition(\n                conn,\n                rec,\n                prev,\n                to=PreparationStatus.FAILED", "            self._require_fence(rec, token, now)\n            return self._transition(\n                conn,\n                rec,\n                prev,\n                to=PreparationStatus.FAILED"),
 ("N42 CMS error masked by a failed fence", S+"service.py", "                    if fence.code is not ErrorCode.CONFLICT:\n                        raise", "                    raise"),
]
import sys
ONLY = set(sys.argv[1:]) or {m[0].split()[0] for m in M}
env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1", SIGNPORT_REQUIRE_LEGACY_ENGINE="1")
backup = os.environ.get("MUT_BACKUP") or tempfile.mkdtemp(prefix="signport-mut-")
shutil.rmtree(backup, ignore_errors=True); shutil.copytree(E + "/src", backup)
for name, rel, old, new in [m for m in M if m[0].split()[0] in ONLY]:
    path = os.path.join(E, rel); text = open(path).read()
    if text.count(old) != 1:
        print(f"{name:52} NOT APPLIED (count={text.count(old)})", flush=True); continue
    open(path, "w").write(text.replace(old, new))
    t = time.time()
    r = subprocess.run([shutil.which("uv") or "uv", "run", "--locked", "pytest", "-q", "-x", "-p", "no:cacheprovider"],
                       cwd=E, env=env, capture_output=True, text=True, timeout=900)
    last = [l for l in r.stdout.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [r.stdout[-200:]]
    print(f"{name:52} {'DETECTED' if r.returncode else 'SURVIVED'} [{last[0].strip()}] {time.time()-t:.0f}s", flush=True)
    shutil.rmtree(E + "/src"); shutil.copytree(backup, E + "/src")
r = subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True)
print("src restored identical:", r.returncode == 0, flush=True)
