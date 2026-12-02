# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
POL, CLI, FET, CTX, CRT, VSVC, CFG = (S + "network/policy.py", S + "network/client.py", S + "network/fetchers.py",
    S + "validation/context.py", S + "validation/certificate.py", S + "validation/service.py", S + "config.py")
SIGS = S + "validation/signatures.py"
M = [
 ("C01 redirects followed", [(CLI, "headers=headers, allow_redirects=False", "headers=headers, allow_redirects=True")]),
 ("C02 environment proxies honoured", [(CLI, "trust_env=False,", "trust_env=True,")]),
 ("C03 only the first DNS answer checked", [(POL, "if not all(self.address_allowed(a) for a in parsed):", "if not self.address_allowed(parsed[0]):")]),
 ("C04 IPv4-mapped not normalised", [(POL, "            if address.ipv4_mapped is not None:\n                return self.address_allowed(address.ipv4_mapped)\n", "")]),
 ("C05 IP literal not checked in the URL", [(POL, '            if not self.address_allowed(literal):\n                raise EgressDenied("address not allowed")\n', "")]),
 ("C06 legacy numeric host accepted", [(POL, "if _LEGACY_NUMERIC_HOST.fullmatch(host):", "if False:")]),
 ("C07 port not restricted", [(POL, "if effective_port not in self.allowed_ports:", "if False:")]),
 ("C08 credentials in URL accepted", [(POL, 'if parts.username is not None or parts.password is not None or "@" in parts.netloc:', "if False:")]),
 ("C09 scheme not restricted", [(POL, 'if scheme not in ("http", "https"):', "if False:")]),
 ("C10 effective peer not checked", [(CLI, "            if _canonical(str(peer[0])) not in candidates:", "            if False:")]),
 ("C11 per-response size limit removed", [(CLI, "                if len(out) + len(chunk) > max_bytes:", "                if False:")]),
 ("C12 candidates not tied to a resolution", [(CLI, "        if not any(wanted <= r for r in self._guarded_resolver.resolutions.get(name, [])):", "        if False:")]),
 ("C13 compressed responses accepted", [(CLI, '            if encoding != "identity":', "            if False:")]),
 ("C14 declared length not checked", [(CLI, "if declared is not None and declared > max_bytes:", "if False:")]),
 ("C15 3xx treated as success", [(CLI, "            if resp.status != 200:", "            if resp.status >= 400:")]),
 ("C16 request budget not enforced", [(CLI, "if self.used >= self.limits.max_requests:", "if False:")]),
 ("C17 time budget not enforced", [(CLI, "        if remaining <= 0:", "        if False:")]),
 ("C18 per-validation concurrency removed", [(CLI, "async with self._semaphore, asyncio.timeout(", "async with asyncio.timeout("), (CLI, "            limit=self.limits.concurrency,", "            limit=100,")]),
 ("C19 process concurrency removed", [(CLI, "while not PROCESS_SLOTS.try_acquire(self.limits.process_concurrency):", "while not PROCESS_SLOTS.try_acquire(10_000):")]),
 ("C20 certvalidator default fetchers used", [(CTX, "fetchers=fetchers.fetchers() if fetchers is not None else None,", "fetchers=None,")]),
 ("C21 historic validation fetches", [(VSVC, "and self._settings.revocation_fetch and validation_time is None", "and self._settings.revocation_fetch")]),
 ("C22 online fetching on by default", [(CFG, 'value = env.get(name, "off")', 'value = env.get(name, "on")')]),
 ("C23 classification ignores collected evidence (definitive pass)", [(CRT, "classify_path(path, crls=combined.crls, ocsps=combined.ocsps, moment=t)", "classify_path(path, crls=evidence.crls, ocsps=evidence.ocsps, moment=t)")]),
 ("C24 redirect configuration accepted", [(CFG, 'if env.get("ENGINE_REVOCATION_MAX_REDIRECTS", "0") != "0":', "if False:")]),
 ("C25 DNS answers with forbidden addresses accepted", [(POL, '            raise EgressDenied("name resolves to a forbidden address")', "            pass")]),
 ("C26 zone identifiers accepted", [(POL, "            if address.scope_id:\n                return False", "            if False:\n                return False")]),
 ("C27 6to4 not blocked", [(POL, '        "2002::/16",  # 6to4\n', "")]),
 ("C28 Teredo/IETF 2001::/23 not blocked", [(POL, '        "2001::/23",  # IETF protocol assignments: Teredo 2001::/32, benchmarking, ORCHID...\n', "")]),
 ("C29 IPv6 not restricted to 2000::/3", [(POL, "            address in _V6_GLOBAL_UNICAST\n            and ", "            ")]),
 ("C30 IPv4 decided by is_global alone", [(POL, "return bool(address.is_global) and not any(address in net for net in _V4_BLOCKED)", "return bool(address.is_global)")]),
 ("C31 socket factory check removed", [(CLI, "            if address not in bound[1]:", "            if False:")]),
 ("C32 cumulative raw budget removed", [(CLI, "        if self.raw > self.limits.max_total_raw_bytes:", "        if False:")]),
 ("C33 cumulative decoded budget removed", [(CLI, "if self.decoded + kept > self.limits.max_total_decoded_bytes:", "if False:")]),
 ("C34 global deadline excludes waits", [(CLI, "overall = asyncio.timeout(remaining)", "overall = asyncio.timeout(None)")]),
 ("C35 failed attempts not counted", [(CLI, "        self.used += 1  # an attempt counts whether or not it succeeds", "        pass")]),
 ("C37 rejected chunk not counted", [(CLI, "                self.budget.count_raw(len(chunk))  # counted first, even if it is then rejected\n                if len(out) + len(chunk) > max_bytes:\n                    raise FetchFailed(\"response too large\")\n", "                if len(out) + len(chunk) > max_bytes:\n                    raise FetchFailed(\"response too large\")\n                self.budget.count_raw(len(chunk))\n")]),
 ("C38 exhausted byte budget allows new attempts", [(CLI, "        self.ensure_open()  # no new attempt once a byte budget is exhausted", "        pass")]),
 ("C48 no budget re-check before connecting", [(CLI, "                        self.budget.ensure_open()  # after every wait, before connecting\n", "")]),
 ("C49 decoded exhaustion not definitive", [(CLI, "            self.exhausted = self.exhausted or \"validation fetch budget exhausted (decoded bytes)\"\n", "")]),
 ("C39 declared length vs remaining budget unchecked", [(CLI, "            if declared is not None and declared > self.budget.remaining_raw():", "            if False:")]),
 ("C40 PDF: definitive instant taken before fetching", [(VSVC, "                    created = clock.now()\n", "")]),
 ("C41 certificate: definitive instant taken before fetching", [(VSVC, "                moment = self._clock.now()  # E5-REV-01: the definitive instant follows every fetch\n", "")]),
 ("C42 PDF: collected evidence ignored by the definitive pass", [(VSVC, "                    collected=gathered[0] if gathered else None,", "                    collected=None,")]),
 ("C43 library context ignores collected evidence", [(CRT, "        evidence=combined,\n", "        evidence=evidence,\n")]),
 ("C44 pyHanko context ignores collected evidence", [(SIGS, "    context = build_validation_context(\n        trust=trust,\n        evidence=combined,", "    context = build_validation_context(\n        trust=trust,\n        evidence=evidence,")]),
 ("C45 declared CRLs not collected when the library stops early", [(CRT, "        await fetchers.collect_crls([asn1_x509.Certificate.load(_der(c)) for c in path])\n", "        pass\n")]),
 ("C46 PDF: a failed collection aborts the validation", [(VSVC, "                        pass  # collection incomplete: what was gathered is still evaluated\n", "                        raise\n")]),
 ("C47 certificate: a failed collection aborts the validation", [(VSVC, "\n                except (ValidationExecutionError, TimeoutError):\n                    pass  # collection incomplete", "\n                except (ValidationExecutionError, TimeoutError):\n                    raise  # collection incomplete")]),
 ("C50 raw exhaustion flag not set (EXPECTED EQUIVALENT)", [(CLI, "            self.exhausted = self.exhausted or \"validation fetch budget exhausted (bytes)\"\n", "")]),
 ("C36 process slot leaked on failure/cancel", [(CLI, "                finally:\n                    PROCESS_SLOTS.release()", "                except asyncio.CancelledError:\n                    raise\n                finally:\n                    pass")]),
]
TESTS = ["tests/unit/test_egress_policy.py", "tests/integration/test_revocation_fetching.py",
         "tests/unit/test_validation_foundation.py", "tests/integration/test_validation_offline.py"]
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
