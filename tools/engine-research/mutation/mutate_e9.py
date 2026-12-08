# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery for the E9 HTTP API (development tool, not shipped).
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
APP, CFG, CON, RUN, STO, SQL = (S + "api/app.py", S + "api/config.py", S + "api/contract.py",
                                S + "api/runtime.py", S + "api/storage.py", S + "persistence/sqlite.py")
M = [
 ("H01 authentication removed", [(APP, "    if not hmac.compare_digest(given, runtime.token_sha256):", "    if False:")]),
 ("H02 production transport check removed", [(APP, '                and scope.get("scheme") != "https"\n                and not probe\n', '                and False\n')]),
 # H02b (E9 health exemption): the probe exemption must not widen to other paths.
 ("H02b transport exemption widened to every path", [(APP, '            probe = scope.get("path") in {"/health/live", "/health/ready"}', '            probe = True')]),
 ("H03 Content-Length precheck removed", [(APP, "    if declared and int(declared[0]) > limit:", "    if False:")]),
 ("H04 streaming body limit removed", [(APP, "        if total > limit:  # chunked or lying Content-Length: never buffer past the limit", "        if False:")]),
 ("H05 schema check skipped", [(APP, "    if problems:\n        raise ApiError(\"VALIDATION_FAILED\", tuple(problems))", "    if False:\n        raise ApiError(\"VALIDATION_FAILED\", tuple(problems))")]),
 ("H06 duplicate JSON members accepted", [(APP, '        if key in out:  # json has already decoded escapes: "a" and "a" collide here', "        if False:")]),
 ("H07 idempotency request mismatch ignored", [(APP, "        if not hmac.compare_digest(existing.request_sha256, request_sha):", "        if False:")]),
 ("H08 bind race answers with the produced resource", [(APP, "    if bound.resource_id != resource:\n        return replay(bound.resource_id), True\n    return replay(resource), False", "    return replay(resource), False")]),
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
 ("H19 idempotency lookup outside the operation guard", [(APP, "    with runtime.engine.operation():\n        existing = ", "    with __import__(\"contextlib\").nullcontext():\n        existing = ")]),
 ("H19b idempotency bind outside the operation guard", [(APP, "    with runtime.engine.operation():\n        bound = ", "    with __import__(\"contextlib\").nullcontext():\n        bound = ")]),
 ("H20 export temporary file not removed", [(STO, "                    with contextlib.suppress(FileNotFoundError):\n                        os.unlink(temp, dir_fd=dir_fd)\n", "                    pass\n")]),
 ("H21 storage/data nesting allowed", [(CFG, "if shared == private or private in shared.parents or shared in private.parents:", "if shared == private:")]),
 ("H22 EACCES read answered as a bad reference", [(STO, "if exc.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG}:", "if exc.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG, errno.EACCES, errno.EPERM}:")]),
 ("H23 idempotency retention ignored", [(APP, "valid_after=runtime.now() - retention)", "valid_after=runtime.now() - retention - dt.timedelta(days=36500))")]),
 ("H24 concurrency bound removed", [(RUN, "asyncio.Semaphore(self.http.max_concurrency)", "asyncio.Semaphore(100000)")]),
 ("H25 every policy reported as ITI validated", [(RUN, '"iti_validated_samples" if validated else "experimental"', '"iti_validated_samples"')]),
 ("H26 policies announced without a policy bundle", [(RUN, "        if not self.engine.normative_provisioned:\n            return out", "        if False:\n            return out")]),
 ("H27 production starts without the policy bundle", [(RUN, 'if self.http.profile == "production" and not self.engine.normative_provisioned:', "if False:")]),
 ("H28 unknown /v1 route not authenticated first", [(APP, "                authenticate(request, runtime())", "                pass")]),
 ("H29 duplicate Idempotency-Key header accepted", [(APP, "    if len(values) != 1 or not _IDEMPOTENCY_KEY.fullmatch(values[0]):", "    if not _IDEMPOTENCY_KEY.fullmatch(values[0]):")]),
 ("H30 Content-Encoding accepted", [(APP, '    if request.headers.get("content-encoding", "identity").lower() != "identity":', "    if False:")]),
 ("H31 Content-Length mismatch accepted", [(APP, "    if declared and total != int(declared[0]):", "    if False:")]),
 ("H32 client disconnect logged as internal error", [(APP, "    if isinstance(exc, ClientDisconnect):", "    if False:")]),
 ("H33 NaN/Infinity accepted by the JSON parser", [(APP, "            parse_constant=_no_constant,", "            parse_constant=None,")]),
 ("H34 top-level non-object accepted by the reader", [(APP, "    if not isinstance(doc, dict):", "    if False:")]),
 ("H35 duplicate Content-Type headers accepted", [(APP, '    if len(content_type) != 1 or content_type[0].lower().replace(" ", "") not in {', '    if len(content_type) < 1 or content_type[0].lower().replace(" ", "") not in {')]),
 ("H36 maintenance lock timeout not mapped (OSError -> internal)", [(APP, "    if isinstance(exc, ConfigurationError | OSError):", "    if isinstance(exc, ConfigurationError):")]),
]
TESTS = ["tests/http/test_http_contract.py", "tests/http/test_http_security.py", "tests/http/test_http_idempotency.py",
         "tests/http/test_http_runtime.py", "tests/http/test_http_hardening.py", "tests/http/test_http_flow.py",
         "tests/integration/test_e7b2_rollback_publication.py"]  # H09/H10: existing REV-07 controls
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
