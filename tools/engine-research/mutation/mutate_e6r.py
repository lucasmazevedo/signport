# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
PS, SIG, SV = S + "pdf/prior_signatures.py", S + "validation/signatures.py", S + "validation/service.py"
M = [
 ("H01 unexecuted dimensions start as passed", [(PS, "        integrity = restrictions = modifications = UNEVALUATED", "        integrity = restrictions = modifications = OK")]),
 ("H02 unevaluated analysis integrity overrides an executed one", [(SIG, "    executed = a.integrity.code != pdfsig.NOT_EVALUATED", "    executed = True")]),
 ("H03 document timestamp integrity assumed passed", [(SIG, "a, analysis, integrity=_as_check(a.integrity), coverage=Check.passed()", "a, analysis, integrity=Check.passed(), coverage=Check.passed()")]),
 ("H04 earlier revisions' form trees not walked", [(PS, "        names = _walk_fields(root)  # limits", "        names = _walk_fields(root) if revision == total - 1 else frozenset({'?'})  # limits")]),
 ("H05 historical signature count not limited", [(PS, "        if len(last_seen) > MAX_PRIOR_SIGNATURES:", "        if False:")]),
 ("H06 preparation may produce one signature too many", [(PS, "    if len(document.signatures) >= MAX_PRIOR_SIGNATURES:", "    if len(document.signatures) > MAX_PRIOR_SIGNATURES:")]),
 ("H07 DocMDP level converted with int()", [(PS, "    if isinstance(value, int) and not isinstance(value, bool) and value in (1, 2, 3):", "    if int(value) in (1, 2, 3):  # type: ignore[call-overload]")]),
 ("H08 FieldMDP /Action not checked strictly", [(PS, '    if not isinstance(action, generic.NameObject) or action not in ("/All", "/Include", "/Exclude"):', "    if action is None:")]),
 ("H09 FieldMDP /Fields entries not checked", [(PS, " or not all(isinstance(n, str) for n in names):", ":")]),
 ("H10 /Lock without /Action read as no lock", [(PS, '            if not isinstance(lock_dict, generic.DictionaryObject) or "/Action" not in lock_dict:', "            if not isinstance(lock_dict, generic.DictionaryObject):"), (PS, "            lock = _fieldmdp(lock_dict)", '            lock = _fieldmdp(lock_dict) if "/Action" in lock_dict else None')]),
 ("H12 field created after the signature read as unreadable restrictions", [(PS, "        except Exception:  # noqa: BLE001\n            field_then = None\n", "        except Exception:  # noqa: BLE001\n            raise\n")]),
 ("H11 malformed /Perms read as no certification", [(PS, '        raise _unreadable("/Perms is not a dictionary")', "        return None")]),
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
