# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery for the E9 HTTP API (development tool, not shipped).
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
PRI = S + "pdf/prior_signatures.py"
APP, CFG, CON, RUN, STO, SQL = (S + "api/app.py", S + "api/config.py", S + "api/contract.py",
                                S + "api/runtime.py", S + "api/storage.py", S + "persistence/sqlite.py")
OPS = S + "api/operations.py"  # E10: idempotency and error mapping moved here verbatim from app.py
M = [
 ("H01 authentication removed", [(APP, "    if not hmac.compare_digest(given, runtime.token_sha256):", "    if False:")]),
 ("H02 production transport check removed", [(APP, '            if runtime is not None and runtime.http.requires_https and scope.get("scheme") != "https":', '            if False:')]),
 # H02b (E9-REV-02): the health exemption reintroduced must be detected.
 ("H02b health probes exempted from HTTPS again", [(APP, '            if runtime is not None and runtime.http.requires_https and scope.get("scheme") != "https":', '            if runtime is not None and runtime.http.requires_https and scope.get("scheme") != "https" and scope.get("path") not in {"/health/live", "/health/ready"}:')]),
 ("H03 Content-Length precheck removed", [(APP, "    if declared and int(declared[0]) > limit:", "    if False:")]),
 ("H04 streaming body limit removed", [(APP, "        if total > limit:  # chunked or lying Content-Length: never buffer past the limit", "        if False:")]),
 ("H05 schema check skipped", [(APP, "    if problems:\n        raise ApiError(\"VALIDATION_FAILED\", tuple(problems))", "    if False:\n        raise ApiError(\"VALIDATION_FAILED\", tuple(problems))")]),
 ("H06 duplicate JSON members accepted", [(APP, '        if key in out:  # json has already decoded escapes: "a" and "a" collide here', "        if False:")]),
 ("H09 decision_window structure unchecked", [(SQL, "    if not (isinstance(window, tuple) and len(window) == 2):  # pyright: ignore[reportUnknownArgumentType]", "    if False:  # pyright: ignore[reportUnknownArgumentType]")]),
 ("H10 decision_window temporal check removed", [(SQL, "            if not (decision_window[0] <= now < decision_window[1]):", "            if False:")]),
 ("H11 internal exception text in the error message", [(APP, '        return error_response(holder.get("runtime"), code, corr(request), details)', '        response = error_response(holder.get("runtime"), code, corr(request), details)\n        if code == "INTERNAL_ERROR":\n            response = JSONResponse({**json.loads(bytes(response.body)), "message": str(exc)}, status_code=response.status_code, headers=dict(response.headers))\n        return response')]),
 ("H12 O_NOFOLLOW removed on the final component", [(STO, "fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)", "fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK, dir_fd=dir_fd)")]),
 ("H13 storage size limit removed", [(STO, "            if info.st_size > self._max:", "            if False:"), (STO, "                if total > self._max:  # the file grew while being read", "                if False:")]),
 ("H14 extra signature algorithm announced", [(RUN, '"signature_algorithms": ["RSA_PKCS1_V1_5"],', '"signature_algorithms": ["RSA_PKCS1_V1_5", "RSA_PSS"],')]),
 ("H15 readiness state_store always ok", [(RUN, "        state_ok = self.engine.keyring_current()", "        state_ok = True")]),
 ("H15b readiness trust_bundle always ok", [(RUN, "            trust_ok = (again.manifest_sha256, again.version) == (", "            trust_ok = True or (again.manifest_sha256, again.version) == (")]),
 ("H15c readiness storage always ok", [(RUN, "        storage = self.storage.check()", "        storage = True")]),
 ("H16 invalid correlation id accepted", [(APP, "            if len(supplied) == 1 and UUID_RE.fullmatch(value):", "            if True:")]),
 ("H17 response contract not validated", [(APP, "        if not rt.contract.is_valid(name, body):  # never emit a body outside the contract", "        if False:")]),
 ("H18 pattern $ not anchored with \\Z", [(CON, '        pattern = pattern[:-1] + r"\\Z"', "        pass")]),
 ("H21 storage/data nesting allowed", [(CFG, "if shared == private or private in shared.parents or shared in private.parents:", "if shared == private:")]),
 ("H22 EACCES read answered as a bad reference", [(STO, "if exc.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG}:", "if exc.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG, errno.EACCES, errno.EPERM}:")]),
 ("H24 concurrency bound removed", [(RUN, "asyncio.Semaphore(self.http.max_concurrency)", "asyncio.Semaphore(100000)")]),
 ("H25 every policy reported as ITI validated", [(RUN, '"iti_validated_samples" if validated else "experimental"', '"iti_validated_samples"')]),
 ("H26 policies announced without a policy bundle", [(RUN, "        if not self.engine.normative_provisioned:\n            return out", "        if False:\n            return out")]),
 ("H27 production starts without the policy bundle", [(RUN, 'if self.http.profile == "production" and not self.engine.normative_provisioned:', "if False:")]),
 ("H28 unknown /v1 route not authenticated first", [(APP, "                authenticate(request, runtime())", "                pass")]),
 ("H29 duplicate Idempotency-Key header accepted", [(APP, "    if len(values) != 1 or not _IDEMPOTENCY_KEY.fullmatch(values[0]):", "    if not _IDEMPOTENCY_KEY.fullmatch(values[0]):")]),
 ("H31 Content-Length mismatch accepted", [(APP, "    if declared and total != int(declared[0]):", "    if False:")]),
 ("H32 client disconnect logged as internal error", [(OPS, "    if isinstance(exc, ClientDisconnect):", "    if False:")]),
 ("H33 NaN/Infinity accepted by the JSON parser", [(APP, "            parse_constant=_no_constant,", "            parse_constant=None,")]),
 ("H34 top-level non-object accepted by the reader", [(APP, "    if not isinstance(doc, dict):", "    if False:")]),
 ("H35 duplicate Content-Type headers accepted", [(APP, '    if len(content_type) != 1 or content_type[0].lower().replace(" ", "") not in {', '    if len(content_type) < 1 or content_type[0].lower().replace(" ", "") not in {')]),
 ("H36 maintenance lock timeout not mapped (OSError -> internal)", [(OPS, "    if isinstance(exc, ConfigurationError | OSError):", "    if isinstance(exc, ConfigurationError):")]),
 # ---- E9-REV round: reservation-based idempotency (REV-03)
 ("H07 idempotency request mismatch ignored", [(OPS, "        if not hmac.compare_digest(current.request_sha256, mine.request_sha256):", "        if False:")]),
 ("H19 idempotency reservation outside the operation guard", [(OPS, "    with engine.operation():\n        current, owned = repo.idempotency_reserve(", "    with __import__(\"contextlib\").nullcontext():\n        current, owned = repo.idempotency_reserve(")]),
 ("H19b idempotency final bind outside the operation guard", [(OPS, "    with engine.operation():\n        repo.idempotency_mark_bound(current)\n    return replay(rid), not owned", "    with __import__(\"contextlib\").nullcontext():\n        repo.idempotency_mark_bound(current)\n    return replay(rid), not owned")]),
 ("H23 idempotency retention ignored", [(OPS, "    valid_after = now - dt.timedelta(seconds=settings.idempotency_retention_seconds)", "    valid_after = now - dt.timedelta(seconds=settings.idempotency_retention_seconds, days=36500)")]),
 ("R01 reservation after the effect (produce before reserve)", [(OPS, "    with engine.operation():\n        current, owned = repo.idempotency_reserve(", "    produce(resource_id)\n    with engine.operation():\n        current, owned = repo.idempotency_reserve(")]),
 ("R02 conflict detected only after the effect", [(OPS, "        if not hmac.compare_digest(current.request_sha256, mine.request_sha256):\n            raise ApiError(\"IDEMPOTENCY_CONFLICT\")  # before any effect", "        if False:\n            raise ApiError(\"IDEMPOTENCY_CONFLICT\")  # before any effect"),
                                        (OPS, "    with engine.operation():\n        repo.idempotency_mark_bound(current)\n    return replay(rid), not owned", "    if current.request_sha256 != mine.request_sha256:\n        raise ApiError(\"IDEMPOTENCY_CONFLICT\")\n    with engine.operation():\n        repo.idempotency_mark_bound(current)\n    return replay(rid), not owned")]),
 # R03a is EQUIVALENT: the repository CAS (R03b's second edit) refuses a live lease as well (defence in depth).
 ("R03a takeover: app-level lease check removed (equivalent)", [(OPS, "            if current.lease_until > now:\n                raise ApiError(\"SERVICE_UNAVAILABLE\")  # the original is (or may be) still running", "            if False:\n                raise ApiError(\"SERVICE_UNAVAILABLE\")  # the original is (or may be) still running")]),
 ("R03b takeover without any lease expiry check", [(OPS, "            if current.lease_until > now:\n                raise ApiError(\"SERVICE_UNAVAILABLE\")  # the original is (or may be) still running", "            if False:\n                raise ApiError(\"SERVICE_UNAVAILABLE\")  # the original is (or may be) still running"),
                                                 (SQL, "or row.state != \"reserved\" or row.lease_until > now:", "or row.state != \"reserved\":")]),
 ("R04 release ignores exists() (frees the key of an existing resource)", [(OPS, "    try:\n        if exists(current.resource_id):\n            return\n        with runtime.engine.operation():", "    try:\n        if False:\n            return\n        with runtime.engine.operation():")]),
 ("R05 failed effect never releases the reservation", [(OPS, "        else:\n            if may_release:\n                _release_unless_produced(runtime, current, exists)\n            raise", "        else:\n            raise")]), ("R06 takeover re-runs with a new resource id", [(OPS, "    rid = current.resource_id\n    try:", "    rid = resource_id\n    try:")]),
 ("R07 final binding never written", [(OPS, "    with engine.operation():\n        repo.idempotency_mark_bound(current)\n    return replay(rid), not owned", "    return replay(rid), not owned")]),
 ("R08 replay of an existing resource does not bind", [(OPS, "            if current.state != \"bound\":\n                with engine.operation():\n                    repo.idempotency_mark_bound(current)\n", "            pass\n")]),
 # ---- REV-01: crash-safe export and ownership
 ("H20 export temporary file not removed", [(STO, "with contextlib.suppress(FileNotFoundError):\n                            os.unlink(temp, dir_fd=staging)\n", "pass\n")]),
 ("R10 recovery ignores the export lock (removes locked files)", [(STO, "                        fcntl.flock(tmp, fcntl.LOCK_EX | fcntl.LOCK_NB)", "                        pass")]),
 ("R11 export does not lock its temporary file", [(STO, "                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # a new file: never contended", "                pass")]),
 ("R16 stale owner release compares only request/resource", [(SQL, "            if row is None or row != current or row.state != \"reserved\":\n                return  # taken over", "            if row is None or (row.request_sha256, row.resource_id) != (current.request_sha256, current.resource_id) or row.state != \"reserved\":\n                return  # taken over")]),
 ("R17 CONFLICT on a missing resource releases the reservation", [(OPS, "                raise ApiError(\"SERVICE_UNAVAILABLE\") from None\n            # produced meanwhile", "                _release_unless_produced(runtime, current, exists)\n                raise ApiError(\"SERVICE_UNAVAILABLE\") from None\n            # produced meanwhile")]),
 ("R18 register_intent duplicate is an internal error", [(SQL, "                raise EngineError(ErrorCode.CONFLICT, \"Preparation id is in use.\") from None", "                raise")]),
 ("R24 run() wait not shielded from AnyIO scopes (spin)", [(RUN, "with anyio.CancelScope(shield=True):", "with anyio.CancelScope():")]),
 ("R25 cancellation dropped when the worker finished meanwhile", [(RUN, "                cancelled = exc  # never lost, even if the worker finished meanwhile", "                if not future.done():\n                    cancelled = exc")]),
 ("R12 ownership checks removed on every component", [(STO, "                if owned:\n                    self._engine_owned(fd, private=False)", "                if False:\n                    self._engine_owned(fd, private=False)")]), ("R12b only the last component is checked (artifacts/ namespace unchecked)", [(STO, "                if owned:\n                    self._engine_owned(fd, private=False)", "                if owned and part == parts[-1]:\n                    self._engine_owned(fd, private=False)")]),
 ("R12c only the namespace is checked (destination directory unchecked)", [(STO, "                if owned:\n                    self._engine_owned(fd, private=False)", "                if owned and part == parts[0]:\n                    self._engine_owned(fd, private=False)")]), ("R13 staging privacy check removed", [(STO, "            self._engine_owned(fd, private=True)", "            pass")]),
 ("R13b staging checked as a shared directory only", [(STO, "            self._engine_owned(fd, private=True)", "            self._engine_owned(fd, private=False)")]),
 ("R14 a different existing destination is accepted", [(STO, "                            if not self._same(dir_fd, name, data):\n                                raise StateIntegrityError(", "                            if False:\n                                raise StateIntegrityError(")]),
 ("R15 created directories are world readable", [(STO, "os.mkdir(part, 0o750, dir_fd=fd)", "os.mkdir(part, 0o777, dir_fd=fd)")]),
 # ---- REV-04: run() lifetime and bounds
 ("R20 slot released before the worker finishes", [(RUN, "        cancelled: BaseException | None = None\n        while not future.done():", "        self._slots.release()\n        cancelled: BaseException | None = None\n        while not future.done():"), (RUN, "        self._slots.release()  # only now: the worker is done", "        pass")]),
 ("R20b cancellation abandons the worker (no wait loop)", [(RUN, "                cancelled = exc  # never lost, even if the worker finished meanwhile", "                raise")]), ("R20c cancellation re-raised while the worker still runs", [(RUN, "                cancelled = exc  # never lost, even if the worker finished meanwhile", "                cancelled = exc\n                break")]), ("R21 waiter bound removed", [(RUN, "        if self._slots.locked() and self._waiting >= self.http.max_queue:", "        if False:")]),
 ("R21b queue bound refuses even with a free slot (old defect)", [(RUN, "        if self._slots.locked() and self._waiting >= self.http.max_queue:", "        if self._waiting >= self.http.max_queue:")]),
 ("R22 close() does not wait for running operations", [(RUN, "        self._workers.shutdown(wait=True)", "        self._workers.shutdown(wait=False)")]),
 ("R23 slot leaked when the worker fails", [(RUN, "        self._slots.release()  # only now: the worker is done\n        if cancelled is not None:\n            raise cancelled\n        return future.result()", "        if cancelled is not None:\n            self._slots.release()\n            raise cancelled\n        result = future.result()\n        self._slots.release()\n        return result")]), # ---- REV-05: page tree and strict JSON
 ("R30 page count trusted from /Count (no traversal)", [(PRI, "    seen: set[tuple[int, int]] = set()\n    stack:", "    return declared\n    seen: set[tuple[int, int]] = set()\n    stack:")]),
 ("R30b declared-count mismatch accepted", [(PRI, "    if leaves != declared:", "    if False:")]),
 ("R30c leaf bound removed", [(PRI, "            if leaves > MAX_PDF_PAGES:", "            if False:")]),
 ("R30d cycle / shared node detection removed", [(PRI, "            if ident in seen:", "            if False:")]),
 ("R30e depth bound removed", [(PRI, " or depth > MAX_PAGE_TREE_DEPTH:", ":")]),
 ("R30f node bound removed", [(PRI, "        if nodes > MAX_PAGE_TREE_NODES or", "        if False or")]),
 ("R31 non-finite float accepted (1e999)", [(APP, "    if not math.isfinite(value):", "    if False:")]),
 ("R32 lone surrogate check removed", [(APP, "        if not _no_surrogates(doc):", "        if False:")]),
 ("R33 duplicate Content-Encoding accepted", [(APP, "    if len(encodings) > 1 or (encodings and encodings[0].lower() != \"identity\"):", "    if encodings and encodings[0].lower() != \"identity\":")]),
 # ---- REV-06: readiness
 ("R40 readiness does not recheck the policy bundle", [(RUN, "            if trust_ok and served is not None:", "            if False:")]),
 ("R41 readiness accepts a different policy bundle digest", [(RUN, "trust_ok = reloaded is not None and reloaded.manifest_sha256 == served.manifest_sha256", "trust_ok = reloaded is not None")]),
 ("R42 draft v4 idempotency table accepted", [(SQL, "            _refuse_draft_v4(conn, applied)", "            pass")]),
 # ---- E9-R2-01: staging creation race and export durability
 ("R50 recovery without the staging lock", [(STO, "                fcntl.flock(fd, fcntl.LOCK_EX)\n            except OSError:", "                pass\n            except OSError:")]),
 ("R51 exporter creates its temporary without the shared staging lock", [(STO, "        fcntl.flock(staging, fcntl.LOCK_SH)", "        pass")]),
 ("R52 identical replay acknowledged without fsync of its directory", [(STO, "                    os.fsync(dir_fd)\n                    return", "                    return")]),
 ("R53 existing ancestors not fsynced (only own mkdir)", [(STO, "                if create:\n                    # E9-R2-01", "                if False:\n                    # E9-R2-01")]),
 ("R54 temporary removal not fsynced in staging", [(STO, "                    os.fsync(staging)", "                    pass")]),
 ("R55 temporary lock failure ignored", [(STO, "                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # a new file: never contended", "                with contextlib.suppress(OSError):\n                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)")]),
 # ---- E9-R2-02: unresolved reservations vs completed-binding retention
 ("R60 retention applied to unresolved reservations (reserve and get)", [(SQL, '    return record.state == "bound" and record.created_at < valid_after', "    return record.created_at < valid_after")]),
 ("R61 reserve replaces an unresolved reservation by age", [(SQL, "            if existing is not None and not _idempotency_expired(existing, valid_after):\n                return existing, False", "            if existing is not None and existing.created_at >= valid_after:\n                return existing, False")]),
 ("R62 cleanup purges unresolved reservations by age", [(SQL, "\"WHERE state = 'bound' AND created_at < ? ORDER BY created_at LIMIT ?)\"", "\"WHERE created_at < ? ORDER BY created_at LIMIT ?)\"")]),
 ("R63 a taken-over (non-original) owner frees the key on failure", [(OPS, "    may_release = owned", "    may_release = True")]),
]
TESTS = ["tests/http/test_http_contract.py", "tests/http/test_http_security.py", "tests/http/test_http_idempotency.py",
         "tests/http/test_http_runtime.py", "tests/http/test_http_hardening.py", "tests/http/test_http_flow.py", "tests/http/test_http_review.py",
         "tests/integration/test_e7b2_rollback_publication.py"]  # H09/H10: existing REV-07 controls
# DEFECT (reported, E9 review round): /health/live answers 503 before the runtime exists because respond()
# needs the runtime; the existing test below encodes the intended 200. Deselected only so that it cannot
# make every mutant look "detected"; remove the deselect when the production defect is fixed.
DESELECT: list[str] = []  # the liveness-before-startup defect was fixed; nothing is deselected
ONLY = set(sys.argv[1:]) or {m[0].split()[0] for m in M}
env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1", SIGNPORT_REQUIRE_LEGACY_ENGINE="1")
backup = os.environ.get("MUT_BACKUP") or tempfile.mkdtemp(prefix="signport-mut-")
shutil.rmtree(backup, ignore_errors=True); shutil.copytree(E + "/src", backup)
base = subprocess.run([shutil.which("uv") or "uv", "run", "--locked", "pytest", "-q", "-x", "-p", "no:cacheprovider", *[f"--deselect={d}" for d in DESELECT], *TESTS],
                      cwd=E, env=env, capture_output=True, text=True, timeout=1200)
print("BASELINE", "green" if base.returncode == 0 else "RED", base.stdout.strip().splitlines()[-1:], flush=True)
if base.returncode:
    sys.exit("baseline is not green: every mutant would look detected")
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
        r = subprocess.run([shutil.which("uv") or "uv", "run", "--locked", "pytest", "-q", "-x", "-p", "no:cacheprovider", *[f"--deselect={d}" for d in DESELECT], *TESTS],
                           cwd=E, env=env, capture_output=True, text=True, timeout=1200)
        last = [l for l in r.stdout.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [r.stdout[-200:]]
        print(f"{name:52} {'DETECTED' if r.returncode else 'SURVIVED'} [{last[0].strip()}] {time.time()-t:.0f}s", flush=True)
    shutil.rmtree(E + "/src"); shutil.copytree(backup, E + "/src")
r = subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True)
print("src restored identical:", r.returncode == 0, flush=True)
