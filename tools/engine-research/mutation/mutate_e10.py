# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery for P1 E10 (EKU, isolation, limits, deadline, shutdown; development tool).
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
EKU, CERT, ADRB = S + "eku.py", S + "validation/certificate.py", S + "pdf/adrb.py"
ISO, WRK, RUN = S + "api/isolation.py", S + "api/worker.py", S + "api/runtime.py"
SIG, VSV = S + "validation/signatures.py", S + "validation/service.py"
M = [
 # ---- E10.1 document-signer EKU (#32)
 ("K01 incompatible EKU accepted in the certificate dimension", [(CERT, "    if profile.document_signer_purposes and not document_signer_eku_compatible(", "    if False and not document_signer_eku_compatible(")]),
 ("K02 any present EKU presumed compatible", [(EKU, "    return bool({o.dotted_string for o in eku} & purposes)", "    return True")]),
 ("K03 malformed EKU presumed compatible", [(EKU, "    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):\n        return False", "    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):\n        return True")]),
 ("K04 preparation does not check the signer EKU", [(ADRB, "    if not document_signer_eku_compatible(cert, DOCUMENT_SIGNER_PURPOSES):", "    if False:")]),
 ("K05 strict certificate parse removed (E10.4 defect)", [(CERT, "        _ = asn1_x509.Certificate.load(der).native", "        pass")]),
 ("K06 certificate route without the strict pre-parse", [(VSV, "                require_decodable(der)", "                pass")]),
 ("K07 InvalidVersion escapes the certificate loader", [(CERT, "    except (ValueError, x509.InvalidVersion):  # InvalidVersion is not a ValueError (E10.4)", "    except ValueError:")]),
 ("K08 pyHanko AttributeError escapes signature validation", [(SIG, "    except (PdfError, ValueError, AttributeError, TypeError) as exc:", "    except (PdfError, ValueError) as exc:")]),
 ("K09 undecodable embedded certificate escapes the analysis", [(SIG, "    except (ValueError, TypeError, UnicodeDecodeError, OverflowError) as exc:\n        # E10.4", "    except ZeroDivisionError as exc:\n        # E10.4")]),
 ("K10 decode guard widened to the whole signature assessment (review M2)", [(SIG, "    except (ValueError, TypeError, UnicodeDecodeError, OverflowError) as exc:\n        # E10.4", "    except ZeroDivisionError as exc:\n        # E10.4"), (SIG, "            assessed = await _signature(\n", "            assessed = await _guarded(_signature(\n"), (SIG, "                collected,\n            )\n        kind = TIMESTAMP_KIND", "                collected,\n            ))\n        kind = TIMESTAMP_KIND"), (SIG, "async def _signature(", "async def _guarded(coro):\n    try:\n        return await coro\n    except (ValueError, TypeError, UnicodeDecodeError, OverflowError):\n        raise EngineError(ErrorCode.DOCUMENT_INVALID, \"PDF signatures could not be analysed.\") from None\n\n\nasync def _signature(")]),
 # ---- E10.2 isolation (#34)
 ("I01 isolation bypassed in process mode", [(RUN, "        if isolation is None:  # test/development only (refused in production)", "        if True:  # test/development only (refused in production)")]),
 ("I02 inline accepted in production", [(ISO, '        if mode == "inline" and profile == "production":', "        if False:")]),
 ("I03 worker crash promoted to success", [(RUN, "            except WorkerFailure as failure:\n                raise to_api_error(failure, op, LIMIT_CODES) from None", "            except WorkerFailure:\n                return {}")]),
 ("I04 result size unbounded", [(ISO, "                if size > MAX_RESULT_BYTES:", "                if False:"), (ISO, "                if len(self._buffer) > HEADER.size + MAX_RESULT_BYTES:", "                if False:")]),
 ("I05 malformed result accepted", [(ISO, '    if result.get("type") != "result" or not isinstance(result.get("ok"), bool):\n        raise WorkerFailure("protocol")', '    if False:\n        raise WorkerFailure("protocol")'), (ISO, '        if set(result) != {"type", "ok", "body"} or not isinstance(result["body"], dict):\n            raise WorkerFailure("protocol")', '        if False:\n            raise WorkerFailure("protocol")')]),
 ("I06 service token forwarded to workers", [(ISO, " if k.startswith(_FORWARDED) and not k.startswith(_HTTP_ONLY)", " if k.startswith(_FORWARDED)")]),
 ("I07 worker group never killed", [(ISO, "            _kill_group(proc)  # before reaping: the group id cannot be reused meanwhile", "            pass")]),
 ("I08 unknown worker codes passed through", [(RUN, "            if code not in self.contract.errors:  # only codes of the canonical registry", "            if False:")]),
 # ---- E10.3 limits and deadline (#35)
 ("L01 CPU limit omitted", [(WRK, "    resource.setrlimit(resource.RLIMIT_CPU, (soft, soft + 1))", "    pass")]),
 ("L02 address-space limit omitted (Linux)", [(WRK, "        resource.setrlimit(resource.RLIMIT_AS, (size, size))", "        pass")]),
 ("L03 core dumps allowed", [(WRK, "    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # first: the init frame carries the state key", "    pass")]),
 ("L04 worker self-termination timer omitted", [(WRK, "    signal.setitimer(signal.ITIMER_REAL, remaining)", "    pass")]),
 # ---- external review round 1
 ("V01 deadline timer armed only after the services are opened (REV-01)", [(WRK, "    try:\n        # before anything slow, including the heavy imports: initialization runs on the clock\n        arm_deadline(init[\"limits\"])\n    except Exception:  # noqa: BLE001 - deadline already reached or limits unusable\n        send({\"type\": \"failed\", \"code\": \"SERVICE_UNAVAILABLE\"})\n        return 1\n", ""), (WRK, "        apply_limits(init[\"limits\"])\n", "        apply_limits(init[\"limits\"])\n        arm_deadline(init[\"limits\"])\n")]),
 ("V02 deadline extended by rounding up and slack (REV-01)", [(WRK, '    remaining = float(limits["deadline_monotonic"]) - time.monotonic()', '    remaining = math.ceil(float(limits["deadline_monotonic"]) - time.monotonic()) + 2')]),
 ("V03 provisional CPU limit during initialization omitted (REV-03)", [(WRK, "    resource.setrlimit(resource.RLIMIT_CPU, (provisional, hard))", "    pass")]),
 ("V04 late buffered result accepted (REV-02)", [(ISO, "                    if time.monotonic() >= self._deadline:\n                        # E10-REV-02", "                    if False:\n                        # E10-REV-02")]),
 ("V05 initialization exhaustion answered as the input limit (REV-03)", [(ISO, '                kind = "startup" if early.kind in ("crash", "cpu", "memory") else early.kind', '                kind = "startup" if early.kind == "crash" else early.kind')]),
 ("L05 resident-set watchdog omitted", [(ISO, "        if rss is not None and rss > self._max_rss:", "        if False:")]),
 ("L06 deadline ignored by the parent", [(ISO, "        if now >= self._deadline:\n            raise WorkerFailure(\"deadline\")", "        if False:\n            raise WorkerFailure(\"deadline\")")]),
 ("L07 deadline reset after the queue", [(RUN, "                result = isolation.execute(op, payload, deadline)", "                result = isolation.execute(op, payload, time.monotonic() + self.isolation_settings.deadline_seconds)")]),
 ("L08 limit exceeded answered as retryable 503", [(ISO, '    if failure.kind in ("cpu", "memory"):', '    if failure.kind in ():')]),
 ("L09 CPU budget configuration ignored", [(ISO, '            cpu_seconds=_int(env, "ENGINE_WORKER_CPU_SECONDS", 60, 1, 900),', "            cpu_seconds=60,")]),
 ("L10 deadline may exceed the idempotency lease", [(ISO, "        if settings.deadline_seconds + LEASE_MARGIN_SECONDS > engine.idempotency_lease_seconds:", "        if False:")]),
 ("L12 no margin between deadline and idempotency lease (review L1)", [(ISO, "        if settings.deadline_seconds + LEASE_MARGIN_SECONDS > engine.idempotency_lease_seconds:", "        if settings.deadline_seconds > engine.idempotency_lease_seconds:")]),
 ("L13 select() instead of poll() (review L2)", [(ISO, "        poller = select.poll()\n", "        readable, writable, _ = select.select([fd], [fd] if events & select.POLLOUT else [], [], POLL_SECONDS)\n        return bool(readable if events & select.POLLIN else writable)\n        poller = select.poll()\n")]),
 ("L14 third-party worker logs emitted (review L4)", [(WRK, "        level=logging.CRITICAL, stream=sys.stderr,", "        level=logging.WARNING, stream=sys.stderr,")]),
 ("L15 completion limit answered as final DOCUMENT_INVALID (review M1)", [(S + "api/operations.py", '    "complete-preparation": "SERVICE_UNAVAILABLE",', '    "complete-preparation": "DOCUMENT_INVALID",')]),
 ("L11 production allowed without RLIMIT_AS", [(ISO, '        if profile == "production" and not address_space_limit_supported():', "        if False:")]),
 # ---- shutdown and readiness
 ("S01 shutdown does not kill overdue workers", [(RUN, "            self.isolation.kill_all()", "            pass")]),
 ("S02 new work admitted while closing", [(RUN, "        if self._closing:\n            raise ApiError(\"SERVICE_UNAVAILABLE\")  # shutting down: no new work", "        if False:\n            raise ApiError(\"SERVICE_UNAVAILABLE\")  # shutting down: no new work")]),
 ("S03 repeated start failures keep the process ready", [(RUN, "        if self.isolation is not None and self.isolation.consecutive_failures >= WORKER_FAILURES_NOT_READY:", "        if False:")]),
 ("S06 close() abandons threads after the grace period (E9 R22 gap)", [(RUN, "        self._workers.shutdown(wait=True)", "        self._workers.shutdown(wait=False)")]),
 ("S04 startup failures never counted", [(ISO, '                if killed_for == "startup":\n                    self._failed()', '                if False:\n                    self._failed()')]),
]
# fast suites first (-x stops at the first failure); the real-worker suites last
TESTS = ["tests/integration/test_e10_eku.py", "tests/unit/test_e10_properties.py",
         "tests/integration/test_e7c_normative_validation.py", "tests/http/test_e10_pathological.py",
         "tests/http/test_e10_isolation.py"]
DESELECT: list[str] = []  # the liveness-before-startup defect was fixed; nothing is deselected
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from runner_support import (  # noqa: E402  (E10-R2-02)
    SUITE_EXIT_FAILED, InfrastructureError, cleanup, exclusive, restored, run_suite,
)

ONLY = set(sys.argv[1:]) or {m[0].split()[0] for m in M}
env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1", SIGNPORT_REQUIRE_LEGACY_ENGINE="1")
backup = os.environ.get("MUT_BACKUP") or tempfile.mkdtemp(prefix="signport-mut-")
SUITE = [shutil.which("uv") or "uv", "run", "--locked", "pytest", "-q", "-x", "-p", "no:cacheprovider",
         *[f"--deselect={d}" for d in DESELECT], *TESTS]


def summary(out: str) -> str:
    last = [l for l in out.splitlines() if " passed" in l or " failed" in l or "error" in l][-1:] or [out[-200:]]
    return last[0].strip()


def judge(name: str, started: float, timeout: float) -> str:
    """One mutant: a test failure is a detection; a hang counts only when it REPRODUCES (a second
    run also hangs) with a green baseline; anything else the suite reports is infrastructure."""
    code, out = run_suite(SUITE, E, env, timeout)
    cleaned = cleanup(E, started)
    if code is None:
        code2, out2 = run_suite(SUITE, E, env, timeout)
        cleaned += cleanup(E, started)
        if code2 is not None:
            return f"INFRA (hang not reproduced: second run exit {code2} [{summary(out2)}]; {cleaned} leftover(s))"
        return f"DETECTED (reproducible hang: killed after {timeout:.0f} s twice; baseline green; {cleaned} leftover(s))"
    if code == 0:
        return f"SURVIVED [{summary(out)}]"
    if code == SUITE_EXIT_FAILED:
        return f"DETECTED [{summary(out)}]" + (f" ({cleaned} leftover(s))" if cleaned else "")
    return f"INFRA (suite exit {code} [{summary(out)}])"


with exclusive(E):
    shutil.rmtree(backup, ignore_errors=True); shutil.copytree(E + "/src", backup)
    t0 = time.time()
    code, out = run_suite(SUITE, E, env, 1800)
    leftover = cleanup(E, t0)
    print("BASELINE", "green" if code == 0 else "RED", [summary(out)], f"({leftover} leftover(s))", flush=True)
    if code != 0:
        sys.exit("baseline is not green: every mutant would look detected")
    timeout = max(300.0, 2 * (time.time() - t0))  # twice the green baseline, at least 5 min
    for name, edits in [m for m in M if m[0].split()[0] in ONLY]:
        t = time.time()
        try:
            with restored(E + "/src", backup):
                texts, ok = {}, True
                for rel, old, new in edits:
                    path = os.path.join(E, rel); text = texts.get(path) or open(path).read()
                    if text.count(old) != 1:
                        print(f"{name:52} NOT APPLIED (count={text.count(old)}: {old[:40]!r})", flush=True); ok = False; break
                    texts[path] = text.replace(old, new)
                if ok:
                    for path, text in texts.items():
                        open(path, "w").write(text)
                    print(f"{name:52} {judge(name, t, timeout)} {time.time()-t:.0f}s", flush=True)
        except InfrastructureError as exc:
            sys.exit(f"{name}: INFRASTRUCTURE FAILURE: {exc}")
    print("src restored identical:", subprocess.run(["diff", "-r", backup, E + "/src"], capture_output=True).returncode == 0, flush=True)
