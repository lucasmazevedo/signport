# SPDX-License-Identifier: AGPL-3.0-or-later
# Targeted mutation battery (development tool, not shipped). See tools/engine-research/README.md.
import os, shutil, subprocess, sys, tempfile, time
E = os.environ["MUT_ENGINE"]  # isolated worktree copy, never the working tree
S = "src/signport_engine/"
PS, ES, BND, SVC = S + "pdf/prior_signatures.py", S + "pdf/external_signing.py", S + "cms/bindings.py", S + "service.py"
M = [
 ("D01 tampered prior accepted (intact ignored)", [(PS, '    if not intact:\n        raise PriorSignatureError(\n            "prior signature does not match the signed bytes (tampered)", DIGEST_MISMATCH\n        )\n', '')]),
 ("D02 invalid prior signature value accepted", [(PS, '    if not valid:\n        raise PriorSignatureError("prior signature value is invalid", SIGNATURE_INVALID)\n', '')]),
 ("D03 prior ByteRange coverage not checked", [(PS, "    if coverage not in _COVERED:", "    if False:")]),
 ("D04 document timestamp imprint ignored", [(PS, "            intact = intact and imprint == sig.compute_digest()", "            intact = intact")]),
 ("D05 field name collision not checked", [(PS, "    if name in document.field_names:", "    if False:")]),
 ("D07 cumulative DocMDP P=1 not checked", [(PS, "    if document.cumulative_docmdp is MDPPerm.NO_CHANGES:", "    if False:")]),
 ("D08 FieldMDP of prior signatures not checked", [(PS, "        if any(spec.is_locked(name) for spec in prior.locks()):", "        if False:")]),
 ("D09 field /Lock FieldMDP not read", [(PS, "            lock = _fieldmdp(lock_dict)", "            lock = None")]),
 ("D10 field /Lock /P not read", [(PS, '                lock_p = _mdp(lock_dict["/P"])', "                lock_p = None")]),
 ("D11 cumulative DocMDP ignores /Lock /P", [(PS, "        levels = [p for s in self.signatures for p in (s.docmdp, s.lock_p) if p is not None]", "        levels = [p for s in self.signatures for p in (s.docmdp,) if p is not None]")]),
 ("D12 suspicious modification accepted", [(PS, '            raise PriorSignatureError("changes after a prior signature are not permitted by it", code)\n', '            continue\n')]),
 ("D13 OTHER modifications accepted", [(PS, '        if level is ModificationLevel.OTHER:\n            raise PriorSignatureError(\n                "changes after a prior signature exceed its permissions", MODIFICATION_NOT_PERMITTED\n            )\n', '')]),
 ("D14 own DocMDP ceiling ignored", [(PS, "    allowed = ceiling.value if ceiling is not None else ModificationLevel.ANNOTATIONS.value", "    allowed = ModificationLevel.ANNOTATIONS.value")]),
 ("D15 diff analysis failure accepted", [(PS, '            raise PriorSignatureError(\n                "changes after a prior signature could not be analysed",\n                MODIFICATION_UNCLASSIFIED,\n                INDETERMINATE,\n            ) from None', '            continue')]),
 ("D16 prefix post-condition removed", [(PS, "    if original is not None and not pdf.startswith(original):", "    if False:")]),
 ("D17 form-field post-condition removed", [(PS, "        if after.field_names != before.field_names | {new_field_name}:", "        if False:")]),
 ("D18 missing new field accepted", [(PS, "    if new_field_name not in after.field_names:", "    if False:")]),
 ("D19 prepare pre-check removed", [(ES, "        before = inspect_prior_signatures(pdf)\n        check_new_field(before, field_name)\n", "        before = None\n")]),
 ("D20 prepare post-condition removed", [(ES, "        verify_prior_signatures(prepared_pdf, new_field_name=field_name, before=before, original=pdf)\n", "        pass\n")]),
 ("D21 finalization re-check removed", [(BND, "        expected = verify_prior_signatures(prepared.prepared_pdf, new_field_name=prepared.field_name)\n        verify_prior_signatures(signed_pdf, new_field_name=prepared.field_name, before=expected)\n", "        pass\n")]),
 ("D22 fixed field name in the service", [(SVC, "            field_name=signature_field_name(pid),\n", "")]),
 ("D23 Engine certifies", [(ES, "            certify=False,  # the Engine never certifies documents (API v1)", "            certify=True,")]),
 ("D24 hierarchical field names allowed", [(ES, '_FIELD_NAME = re.compile(r"[A-Za-z0-9_-]{1,200}")', '_FIELD_NAME = re.compile(r"[A-Za-z0-9_. -]{0,201}")')]),
 ("D25 own field not excluded from inspection", [(PS, " if n != exclude]", "]")]),
 ("D26 unreadable restrictions assumed permissive", [(PS, '        raise _unreadable("prior signature restrictions could not be read") from None', '        return PriorSignature(SignatureIdentity("x", (0, 0), (0, 0), (0, 1, 2, 1), 0, "", kind), None, None, None, None)')]),
 ("D27 restrictions read from the latest revision", [(PS, "        field_then = historical(field_ref.reference)", "        field_then = field_ref.get_object()")]),
 ("D28 later redefinition of the signature object accepted", [(PS, "    if introduced != sig.signed_revision:", "    if False:")]),
 ("D29 /Perms /DocMDP change after certification accepted", [(PS, '                if certified_then and current_certification != value_refs[index]:', '                if False:')]),
 ("D30 certification not required to be first", [(PS, "        if certified_then and index != 0:", "        if False:")]),
 ("D31 prior signature identities not compared", [(PS, "        if after.identities != before.identities:", "        if False:")]),
 ("D32 shared signature object accepted", [(PS, '            if value_refs.count(value_refs[index]) > 1:', '            if False:')]),
 ("D33 explicit ByteRange order/bounds removed", [(PS, "    if start != 0 or first <= 0 or second <= first or length <= 0 or second + length > size:", "    if False:")]),
 ("D34 malformed field reference skipped", [(PS, '            if not isinstance(ref, generic.IndirectObject):\n                raise PriorSignatureError("malformed form field reference")', '            if not isinstance(ref, generic.IndirectObject):\n                continue')]),
 ("D35 unknown /Reference method accepted", [(PS, '        if method in seen or method not in ("/DocMDP", "/FieldMDP"):', "        if method in seen:")]),
 ("D36 signature count checked after parsing", [(PS, "        if len(filled) > MAX_PRIOR_SIGNATURES:  # before any CMS is parsed", "        if False:")]),
 ("D37 revision limit removed", [(PS, "        if reader.xrefs.total_revisions > MAX_REVISIONS:", "        if False:")]),
 ("D38 field cycles not detected", [(PS, "            if ref.reference in seen:", "            if False:")]),
 ("D39 field value replaced after signing accepted", [(PS, "        if value_then is None or _ref(value_then) != _ref(value_ref):", "        if False:")]),
 ("D40 pyHanko assertion escapes as internal error", [(ES, "    except (PdfError, ValueError, KeyError, TypeError, AssertionError):  # untrusted structure", "    except (PdfError, ValueError, KeyError, TypeError):")]),
]
TESTS = ["tests/integration/test_incremental_signatures.py", "tests/integration/test_multi_signature_validation.py", "tests/integration/test_external_signing.py",
         "tests/integration/test_service.py", "tests/integration/test_failures.py", "tests/integration/test_e6_review.py"]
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
