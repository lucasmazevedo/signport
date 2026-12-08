# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
PS, SIG, SV = S + "pdf/prior_signatures.py", S + "validation/signatures.py", S + "validation/service.py"
M = [
 ("G01 analysis recomputed in the collection pass", [(SV, "                    fetchers=fetchers,\n                    analysis=analysis,\n", "                    fetchers=fetchers,\n")]),
 ("G02 analysis integrity never downgrades pyHanko's", [(SIG, "    if executed and not a.integrity.passed and integrity.status is C.CheckStatus.PASSED:", "    if False:")]),
 ("G03 structural failure ignored by validation", [(SIG, "    if not a.structure.passed:\n        return integrity, _as_check(a.structure), Check.indeterminate(NOT_EVALUATED), diagnostics\n", "")]),
 ("G04 modifications not taken from the analysis", [(SIG, "    outcome = a.modifications_check if analysis.document.passed else analysis.document", "    outcome = pdfsig.OK")]),
 ("G05 restriction problems not reported", [(PS, "        return self.restrictions if not self.restrictions.passed else self.modifications", "        return self.modifications")]),
 ("G06 removed signatures not reported", [(SIG, "        for removed in analysis.removed:", "        for removed in ():")]),
 ("G07 unrecognized signatures validated as recognized", [(SIG, "        if not a.recognized:  # pyHanko", "        if False:  # pyHanko")]),
 ("G08 removed signature not marked", [(SIG, '        "modifications": gone,\n        **cert.checks,', '        "modifications": Check.passed(),\n        **cert.checks,')]),
 ("G09 bytes after the last revision accepted", [(PS, "        and sig.signed_revision == reader.xrefs.total_revisions - 1", "        and False")]),
 ("G10 unsupported SubFilter accepted", [(PS, '            if str(sig.sig_object.get("/SubFilter")) not in _SUBFILTERS:', "            if False:")]),
 ("G11 generic vs FieldMDP violation codes swapped", [(PS, "            code = MODIFICATION_NOT_PERMITTED if spec is None else FIELDMDP_VIOLATION", "            code = FIELDMDP_VIOLATION if spec is None else MODIFICATION_NOT_PERMITTED")]),
 ("G12 DocMDP violation reported as generic", [(PS, '                "changes after a prior signature exceed its permissions", DOCMDP_VIOLATION', '                "changes after a prior signature exceed its permissions", MODIFICATION_NOT_PERMITTED')]),
 ("G13 indeterminate outcome reported as passed", [(SIG, "    return Check.indeterminate(outcome.code or pdfsig.MODIFICATION_UNCLASSIFIED)", "    return Check.passed()")]),
 ("G14 report not in revision order", [(SIG, "    return sorted(results, key=lambda r: -1 if r.signed_revision is None else r.signed_revision)", "    return results")]),
 ("G15 document-level outcome ignored", [(SIG, "    outcome = a.modifications_check if analysis.document.passed else analysis.document", "    outcome = a.modifications_check")]),
 ("G16 removed-signature detection disabled", [(PS, "        if value_ref in current:\n            continue\n", "        continue\n")]),
 ("G17 expected signature chosen by list position", [(SV, "                    is_expected_target=i in targets,", "                    is_expected_target=i == len(assessed) - 1,")]),
 ("G18 document timestamp compared with the expected signer", [(SV, "    signers = [i for i, a in enumerate(assessed) if a.kind == SIGNATURE_KIND]", "    signers = list(range(len(assessed)))")]),
 ("G19 missing expected signature ignored", [(SV, "            missing_expected = bool(assessed) and expected_certificate_sha256 is not None and not targets", "            missing_expected = False")]),
 ("G20 analysis in /Fields order, not revision order", [(PS, "    return sorted(found, key=lambda item: item[0].signed_revision)", "    return found")]),
 ("G21 collection pass fetches for rejected signatures", [(SIG, "        if fetchers is not None and not _worth_collecting(a):", "        if False:")]),
 ("G22 collection ignores broken integrity", [(SIG, " and a.integrity.status != pdfsig.FAILED", "")]),
 ("G23 analysis not run before the collection pass", [(SV, "        analysis = analyse_pdf(pdf)\n", "        analysis = None  # type: ignore\n")]),
 ("G24 one signature chosen silently among a tie", [(SV, "    return frozenset(i for i in signers if assessed[i].signed_revision == latest)", "    return frozenset({max(i for i in signers if assessed[i].signed_revision == latest)})")]),
 ("G25 unknown revision assumed earlier", [(SV, "    if None in revisions:", "    if False:")]),
]
TESTS = ["tests/integration/test_multi_signature_validation.py", "tests/integration/test_incremental_signatures.py",
         "tests/integration/test_validation_reports.py", "tests/integration/test_revocation_fetching.py", "tests/integration/test_e6_review.py"]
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
