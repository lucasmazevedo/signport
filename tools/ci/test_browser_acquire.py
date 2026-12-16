# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Behavioural controls for tools/ci/browser_acquire.py on small synthetic archives. No network, no browser: nothing
here executes a file taken from an archive, and the real approved-browser.json is only read, never changed."""
import copy
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import browser_acquire as ba  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
REAL_IDENTITY = os.path.join(ROOT, "apps/extension/tests/browser/acquisition-identity.json")
APPROVED = os.path.join(ROOT, "apps/extension/tests/browser/approved-browser.json")


def add(archive, name, data=b"", mode=0o644, kind=stat.S_IFREG):
    info = zipfile.ZipInfo(name)
    info.external_attr = ((kind | mode) & 0xFFFFFFFF) << 16
    archive.writestr(info, data)


def build(path, extra=None, drop=None):
    """A small archive that follows the approved layout: a root, nested files, one executable."""
    with zipfile.ZipFile(path, "w") as archive:
        add(archive, "chrome-linux64/", b"", 0o755, stat.S_IFDIR)
        add(archive, "chrome-linux64/chrome", b"not a program", 0o755)
        add(archive, "chrome-linux64/data.pak", b"data", 0o644)
        add(archive, "chrome-linux64/sub/", b"", 0o755, stat.S_IFDIR)
        add(archive, "chrome-linux64/sub/lib.so", b"lib", 0o755)
        for item in extra or []:
            item(archive)
    return path


def identity_for(archive_path, **overrides):
    sha, md5, size = ba.hash_file(archive_path)
    with open(REAL_IDENTITY, encoding="utf-8") as handle:
        identity = json.load(handle)
    identity["archive"].update({"sha256": sha, "bytes": size, "entries": 5, "files": 3, "directories": 2})
    identity["source"]["md5Base64"] = md5
    return identity


def with_tree(identity, archive_path):
    work = tempfile.mkdtemp()
    try:
        entries = ba.inspect_archive(archive_path, identity)
        ba.extract_archive(archive_path, entries, os.path.join(work, "t"))
        digest, files = ba.tree_digest(os.path.join(work, "t"))
    finally:
        subprocess.run(["rm", "-rf", work], check=True)
    identity["tree"].update({"digest": digest, "files": len(files), "bytes": sum(v[0] for v in files.values())})
    return identity


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.archive = build(os.path.join(self.dir.name, "a.zip"))
        self.identity = with_tree(identity_for(self.archive), self.archive)
        self.counter = 0

    def run_acquire(self, identity=None, archive=None):
        self.counter += 1
        work = os.path.join(self.dir.name, f"w{self.counter}")
        return ba.acquire(identity or self.identity, work, None, archive or self.archive), work


class Acceptance(Case):
    def test_matching_archive_is_accepted_and_executes_nothing(self):
        record, work = self.run_acquire()
        self.assertEqual(record["status"], "match")
        self.assertIs(record["browserExecuted"], False)
        self.assertEqual(record["runtimeAuthorization"], "none")
        self.assertEqual(ba.validate_evidence(record), [])
        self.assertTrue(os.access(os.path.join(work, "tree/chrome-linux64/chrome"), os.X_OK))
        self.assertEqual(open(os.path.join(work, "tree/chrome-linux64/chrome"), "rb").read(), b"not a program")

    def test_tree_digest_matches_the_node_algorithm(self):
        script = (
            "import {hashTree} from './apps/extension/tests/browser/identity.mjs';"
            "const r=await hashTree(process.argv[1]);console.log(r.digest ?? r.treeDigest ?? JSON.stringify(r).slice(0,200));"
        )
        node = os.path.expanduser("~/.cache/signport/node-v22.19.0-darwin-arm64/bin/node")
        if not os.path.exists(node):
            node = "node"
        work = os.path.join(self.dir.name, "cmp")
        record, work = self.run_acquire()
        try:
            out = subprocess.run([node, "--input-type=module", "-e", script, os.path.join(work, "tree")], cwd=ROOT, capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            self.skipTest("node unavailable")
        if out.returncode != 0:
            self.skipTest("node could not run identity.mjs here: " + out.stderr[:120])
        self.assertEqual(out.stdout.strip(), record["tree"]["digest"])


class Refusals(Case):
    def refuse(self, identity=None, archive=None, text=""):
        with self.assertRaises(ba.Mismatch) as caught:
            self.run_acquire(identity, archive)
        self.assertIn(text, str(caught.exception))

    def mutate(self, section, field, value):
        identity = copy.deepcopy(self.identity)
        identity[section][field] = value
        return identity

    def test_wrong_archive_sha256(self):
        self.refuse(self.mutate("archive", "sha256", "0" * 64), text="SHA-256")

    def test_wrong_expected_size(self):
        self.refuse(self.mutate("archive", "bytes", self.identity["archive"]["bytes"] + 1), text="bytes")

    def test_wrong_transfer_md5(self):
        self.refuse(self.mutate("source", "md5Base64", "AAAAAAAAAAAAAAAAAAAAAA=="), text="MD5")

    def test_wrong_tree_digest(self):
        self.refuse(self.mutate("tree", "digest", "1" * 64), text="tree digest")

    def test_wrong_tree_inventory(self):
        self.refuse(self.mutate("tree", "files", 99), text="inventory")

    def test_wrong_entry_inventory(self):
        self.refuse(self.mutate("archive", "entries", 6), text="inventory")

    def test_executable_not_executable(self):
        identity = self.mutate("tree", "executable", "chrome-linux64/data.pak")
        self.refuse(identity, text="executable")

    def test_wrong_executable_bit_state_changes_the_tree_digest(self):
        other = build(os.path.join(self.dir.name, "b.zip"))
        with zipfile.ZipFile(other) as source, zipfile.ZipFile(os.path.join(self.dir.name, "c.zip"), "w") as target:
            for info in source.infolist():
                data = source.read(info)
                if info.filename.endswith("lib.so"):
                    info.external_attr = (stat.S_IFREG | 0o644) << 16
                target.writestr(info, data)
        changed = os.path.join(self.dir.name, "c.zip")
        identity = identity_for(changed)
        identity["tree"] = copy.deepcopy(self.identity["tree"])
        self.refuse(identity, changed, text="tree digest")


class UnsafeArchives(Case):
    def attempt(self, extra):
        path = build(os.path.join(self.dir.name, f"u{self.counter}.zip"), extra)
        identity = identity_for(path)
        identity["archive"]["entries"] += 1
        identity["archive"]["files"] += 1
        with self.assertRaises(ba.Mismatch) as caught:
            self.run_acquire(identity, path)
        return str(caught.exception), path

    def test_traversal(self):
        text, _ = self.attempt([lambda z: add(z, "chrome-linux64/../evil", b"x")])
        self.assertIn("unsafe", text)

    def test_absolute_path(self):
        text, _ = self.attempt([lambda z: add(z, "/etc/evil", b"x")])
        self.assertIn("unsafe", text)

    def test_backslash_and_drive(self):
        for name in ("chrome-linux64\\evil", "C:evil"):
            text, _ = self.attempt([lambda z, n=name: add(z, n, b"x")])
            self.assertIn("unsafe", text)

    def test_duplicate_normalized_path(self):
        text, _ = self.attempt([lambda z: add(z, "chrome-linux64/./data.pak", b"y")])
        self.assertIn("unsafe", text)
        text, _ = self.attempt([lambda z: add(z, "chrome-linux64/data.pak", b"y")])
        self.assertIn("duplicate", text)

    def test_symlink(self):
        text, _ = self.attempt([lambda z: add(z, "chrome-linux64/link", b"data.pak", 0o777, stat.S_IFLNK)])
        self.assertIn("symbolic link", text)

    def test_special_file(self):
        text, _ = self.attempt([lambda z: add(z, "chrome-linux64/fifo", b"", 0o644, stat.S_IFIFO)])
        self.assertIn("special", text)

    def test_setuid_setgid_sticky(self):
        for bit in (stat.S_ISUID, stat.S_ISGID, stat.S_ISVTX):
            text, _ = self.attempt([lambda z, b=bit: add(z, "chrome-linux64/s", b"x", 0o755 | b)])
            self.assertIn("setuid", text)

    def test_owner_only_non_executable_files_are_accepted_and_keep_their_mode(self):
        path = build(os.path.join(self.dir.name, "m.zip"), [lambda z: add(z, "chrome-linux64/deb.deps", b"deps", 0o600)])
        identity = identity_for(path)
        identity["archive"].update({"entries": 6, "files": 4})
        identity = with_tree(identity, path)
        record, work = self.run_acquire(identity, path)
        self.assertEqual(record["status"], "match")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(work, "tree/chrome-linux64/deb.deps")).st_mode), 0o600)
        self.assertEqual(record["tree"]["executableFiles"], 2)

    def test_unexpected_permissions(self):
        for mode in (0o666, 0o664, 0o640, 0o700, 0o777, 0o400):
            text, _ = self.attempt([lambda z, m=mode: add(z, "chrome-linux64/w", b"x", m)])
            self.assertIn("permissions", text, oct(mode))

    def test_unexpected_root(self):
        text, _ = self.attempt([lambda z: add(z, "other/file", b"x")])
        self.assertIn("root", text)

    def test_encrypted_entry(self):
        path = build(os.path.join(self.dir.name, "enc.zip"), [lambda z: add(z, "chrome-linux64/enc", b"x")])
        data = bytearray(open(path, "rb").read())
        marker = data.index(b"PK\x01\x02", data.index(b"chrome-linux64/enc") - 200)
        while data[marker + 46 : marker + 46 + len(b"chrome-linux64/enc")] != b"chrome-linux64/enc":
            marker = data.index(b"PK\x01\x02", marker + 1)
        data[marker + 8] |= 0x1  # general purpose bit 0 in the central directory header
        open(path, "wb").write(data)
        identity = identity_for(path)
        identity["archive"]["entries"] += 1
        identity["archive"]["files"] += 1
        with self.assertRaises(ba.Mismatch) as caught:
            self.run_acquire(identity, path)
        self.assertIn("encrypted", str(caught.exception))

    def test_nothing_is_extracted_when_inspection_fails(self):
        _, path = self.attempt([lambda z: add(z, "chrome-linux64/../evil", b"x")])
        work = os.path.join(self.dir.name, f"w{self.counter}")
        self.assertFalse(os.path.exists(os.path.join(work, "tree")))
        self.assertFalse(os.path.exists(os.path.join(self.dir.name, "evil")))

    def test_failed_extraction_leaves_no_tree(self):
        original = ba.tree_digest

        def boom(_):
            raise OSError("disk")

        ba.tree_digest = boom
        try:
            with self.assertRaises(OSError):
                self.run_acquire()
        finally:
            ba.tree_digest = original
        self.assertFalse(os.path.exists(os.path.join(self.dir.name, f"w{self.counter}", "tree")))

    def test_dirty_work_directory_is_refused(self):
        work = os.path.join(self.dir.name, "dirty")
        os.makedirs(work)
        open(os.path.join(work, "x"), "w").close()
        with self.assertRaises(ba.AcquisitionError) as caught:
            ba.acquire(self.identity, work, None, self.archive)
        self.assertEqual(caught.exception.kind, "filesystem")

    def test_symlink_in_tree_is_refused_by_the_digest(self):
        record, work = self.run_acquire()
        os.symlink("chrome", os.path.join(work, "tree/chrome-linux64/ln"))
        with self.assertRaises(ba.Mismatch):
            ba.tree_digest(os.path.join(work, "tree"))


class Identity(Case):
    def write(self, identity):
        path = os.path.join(self.dir.name, "id.json")
        json.dump(identity, open(path, "w"))
        return path

    def test_real_identity_is_well_formed_and_acquisition_only(self):
        identity = ba.load_identity(REAL_IDENTITY)
        self.assertEqual(identity["browser"]["version"], "156.0.8078.4")
        self.assertEqual(identity["archive"]["sha256"], "43fd31766c7533a02dda2ded5ad50c2f861cd5400be7509c0abad71129f79d79")
        self.assertEqual(identity["source"]["generation"], "1790731355934588")
        self.assertEqual(identity["tree"]["digest"], "802495a348194f4f20253153737c702171749ebbd94f01b1b5e7f858fc44bafb")

    def test_missing_identity_and_missing_fields_fail(self):
        with self.assertRaises(FileNotFoundError):
            ba.load_identity(os.path.join(self.dir.name, "none.json"))
        for section, field in (("archive", "sha256"), ("source", "generation"), ("tree", "digest"), ("browser", "version")):
            identity = copy.deepcopy(self.identity)
            del identity[section][field]
            with self.assertRaises(ba.Mismatch):
                ba.load_identity(self.write(identity))

    def test_placeholder_digest_and_non_https_fail(self):
        for section, field, value in (("archive", "sha256", "TODO"), ("tree", "digest", "0" * 63), ("source", "archiveUrl", "http://x/y.zip")):
            identity = copy.deepcopy(self.identity)
            identity[section][field] = value
            with self.assertRaises(ba.Mismatch):
                ba.load_identity(self.write(identity))

    def test_record_not_marked_acquisition_only_fails(self):
        identity = copy.deepcopy(self.identity)
        identity["authorization"] = "runtime"
        with self.assertRaises(ba.Mismatch):
            ba.load_identity(self.write(identity))

    def test_unexpected_browser_version_in_remote_metadata(self):
        class Fake:
            def get_json(self, url):
                return {"version": "157.0.1.1", "revision": "1", "downloads": {"chrome": []}}

        with self.assertRaises(ba.Mismatch) as caught:
            ba.verify_remote_metadata(Fake(), self.identity, {})
        self.assertIn("version", str(caught.exception))

    def remote(self, **changes):
        identity = ba.load_identity(REAL_IDENTITY)
        source = identity["source"]

        class Fake:
            def get_json(_, url):
                if url == source["metadataUrl"]:
                    return {"version": identity["browser"]["version"], "revision": identity["browser"]["chromiumSourceRevision"], "downloads": {"chrome": [{"platform": "linux64", "url": source["archiveUrl"]}]}}
                meta = {"bucket": source["bucket"], "name": source["object"], "generation": source["generation"], "metageneration": source["metageneration"], "size": str(identity["archive"]["bytes"]), "md5Hash": source["md5Base64"], "crc32c": source["crc32cBase64"]}
                meta.update(changes)
                return meta

        return identity, Fake()

    def test_remote_metadata_accepts_the_approved_object(self):
        identity, fake = self.remote()
        record = {}
        ba.verify_remote_metadata(fake, identity, record)
        self.assertEqual(record["object"]["generation"], "1790731355934588")

    def test_wrong_generation_size_or_md5_in_remote_metadata(self):
        for field, value in (("generation", "1"), ("size", "1"), ("md5Hash", "x"), ("metageneration", "2"), ("crc32c", "x")):
            identity, fake = self.remote(**{field: value})
            with self.assertRaises(ba.Mismatch):
                ba.verify_remote_metadata(fake, identity, {})

    def test_missing_remote_metadata_field(self):
        identity, fake = self.remote(generation=None)
        with self.assertRaises(ba.Mismatch):
            ba.verify_remote_metadata(fake, identity, {})

    def test_download_is_refused_when_redirected_or_wrong_generation(self):
        for headers, effective in (({"x-goog-generation": ["1"]}, None), ({"x-goog-generation": ["1790731355934588"]}, "https://elsewhere/x")):
            identity = self.identity
            url = f"{identity['source']['archiveUrl']}?generation={identity['source']['generation']}"

            class Fake:
                def get_json(_, u):
                    raise ba.Mismatch("stop")

                def download(_, u, dest, **_kw):
                    open(dest, "wb").write(open(self.archive, "rb").read())
                    sha, md5, size = ba.hash_file(dest)
                    return headers, sha, md5, size, effective or url

            original = ba.verify_remote_metadata
            ba.verify_remote_metadata = lambda *args: None  # the download checks are the subject here
            try:
                with self.assertRaises(ba.Mismatch) as caught:
                    ba.acquire(identity, os.path.join(self.dir.name, "net"), Fake(), None)
            finally:
                ba.verify_remote_metadata = original
            self.assertTrue("redirected" in str(caught.exception) or "generation" in str(caught.exception))
            subprocess.run(["rm", "-rf", os.path.join(self.dir.name, "net")], check=True)

    def test_download_with_the_approved_generation_is_accepted(self):
        identity = self.identity
        url = f"{identity['source']['archiveUrl']}?generation={identity['source']['generation']}"

        class Fake:
            def download(_, u, dest, **_kw):
                open(dest, "wb").write(open(self.archive, "rb").read())
                sha, md5, size = ba.hash_file(dest)
                return {"x-goog-generation": [identity["source"]["generation"]], "x-goog-hash": ["md5=" + md5, "crc32c=" + identity["source"]["crc32cBase64"]]}, sha, md5, size, url

        original = ba.verify_remote_metadata
        ba.verify_remote_metadata = lambda f, i, r: (ba.begin(r, "version-metadata"), ba.begin(r, "object-metadata"))
        try:
            record = ba.acquire(identity, os.path.join(self.dir.name, "net2"), Fake(), None)
        finally:
            ba.verify_remote_metadata = original
        self.assertEqual(record["status"], "match")
        self.assertEqual(record["download"]["transferChecksums"], {"md5": "header matches the approved value", "crc32c": "header matches the approved value"})
        self.assertEqual([x["name"] for x in record["stages"]][-4:], ["archive-inspection", "extraction", "tree-verification", "evidence-validation"])


class FollowUps(Case):
    """Review follow-ups A-1 to A-8: bounded download, directory bits, cleanup, stages, ordering, identity strictness."""

    def fake_fetcher(self, body, headers=None, status=200, clock=None):
        import email.message

        message = email.message.Message()
        for key, value in (headers or {}).items():
            message[key] = value
        data = [body]

        class Response:
            def __init__(inner):
                inner.headers = message
                inner.status = status
                inner.reads = 0

            def __enter__(inner):
                return inner

            def __exit__(inner, *_):
                return False

            def read(inner, n=-1):
                inner.reads += 1
                if clock:
                    clock()
                chunk, data[0] = data[0][:n], data[0][n:]
                return chunk

            def geturl(inner):
                return "https://x/y"

        fetcher = ba.Fetcher()
        response = Response()
        fetcher.open = lambda url: response
        return fetcher, response

    def test_stream_longer_than_the_approved_size_is_stopped(self):
        fetcher, response = self.fake_fetcher(b"x" * (2 << 20) + b"y")
        dest = os.path.join(self.dir.name, "d.part")
        with self.assertRaises(ba.AcquisitionError) as caught:
            fetcher.download("https://x/y", dest, expected_size=1 << 20)
        self.assertEqual(caught.exception.kind, "download")
        self.assertLessEqual(response.reads, 2)

    def test_wrong_content_length_is_refused_before_streaming(self):
        fetcher, response = self.fake_fetcher(b"x" * 10, {"Content-Length": "11"})
        with self.assertRaises(ba.AcquisitionError):
            fetcher.download("https://x/y", os.path.join(self.dir.name, "e.part"), expected_size=10)
        self.assertEqual(response.reads, 0)

    def test_exact_size_stream_is_accepted_and_headers_are_reported_first(self):
        fetcher, _ = self.fake_fetcher(b"x" * 10, {"Content-Length": "10", "X-Goog-Hash": "md5=a"})
        seen = []
        result = fetcher.download("https://x/y", os.path.join(self.dir.name, "f.part"), expected_size=10, on_headers=seen.append)
        self.assertEqual(result[3], 10)
        self.assertEqual(seen[0]["x-goog-hash"], ["md5=a"])

    def test_download_deadline_stops_a_slow_stream(self):
        ticks = iter(range(0, 10000, 400))
        original = ba.time.monotonic
        ba.time.monotonic = lambda: next(ticks)
        try:
            fetcher, _ = self.fake_fetcher(b"x" * (5 << 20))
            with self.assertRaises(ba.AcquisitionError) as caught:
                fetcher.download("https://x/y", os.path.join(self.dir.name, "g.part"), expected_size=5 << 20)
        finally:
            ba.time.monotonic = original
        self.assertIn("time limit", str(caught.exception))

    def test_deadline_leaves_room_inside_the_job_timeout(self):
        import re

        text = open(os.path.join(ROOT, ".github/workflows/scaffold.yml"), encoding="utf-8").read()
        job = text[text.index("\n  browser-acquisition:\n") :]
        minutes = int(re.search(r"timeout-minutes: (\d+)", job).group(1))
        self.assertLessEqual(ba.DOWNLOAD_DEADLINE + 300, minutes * 60)

    def test_partial_download_file_is_removed_on_failure(self):
        identity = self.identity
        work = os.path.join(self.dir.name, "pd")

        class Fake:
            def download(_, u, dest, **_kw):
                open(dest, "wb").write(b"partial")
                raise ba.AcquisitionError("download", "interrupted")

        original = ba.verify_remote_metadata
        ba.verify_remote_metadata = lambda f, i, r: (ba.begin(r, "version-metadata"), ba.begin(r, "object-metadata"))
        try:
            with self.assertRaises(ba.AcquisitionError):
                ba.acquire(identity, work, Fake(), None)
        finally:
            ba.verify_remote_metadata = original
        self.assertEqual(os.listdir(work), [])

    def test_directory_entries_with_special_bits_are_refused(self):
        for bit in (stat.S_ISUID, stat.S_ISGID, stat.S_ISVTX):
            path = build(os.path.join(self.dir.name, f"d{bit}.zip"), [lambda z, b=bit: add(z, "chrome-linux64/sd/", b"", 0o755 | b, stat.S_IFDIR)])
            identity = identity_for(path)
            with self.assertRaises(ba.Mismatch) as caught:
                self.run_acquire(identity, path)
            self.assertIn("setuid", str(caught.exception), oct(bit))

    def test_ordinary_directory_entries_are_still_accepted(self):
        record, _ = self.run_acquire()
        self.assertEqual(record["status"], "match")

    def test_tree_is_removed_when_the_digest_or_inventory_check_fails(self):
        for section, field, value in (("tree", "digest", "1" * 64), ("tree", "files", 99), ("tree", "bytes", 1)):
            identity = copy.deepcopy(self.identity)
            identity[section][field] = value
            with self.assertRaises(ba.Mismatch):
                self.run_acquire(identity)
            self.assertFalse(os.path.exists(os.path.join(self.dir.name, f"w{self.counter}", "tree")), field)

    def test_evidence_validation_failure_names_its_own_stage_and_removes_the_tree(self):
        original = ba.validate_evidence
        ba.validate_evidence = lambda record, final=True: ["forced"]
        try:
            record = ba.new_record(self.identity)
            with self.assertRaises(ba.Mismatch):
                ba.acquire(self.identity, os.path.join(self.dir.name, "ev"), None, self.archive, record)
        finally:
            ba.validate_evidence = original
        ba.finish(record, "mismatch", "identity", "forced")
        self.assertEqual(record["failedStage"], "evidence-validation")
        self.assertEqual(record["stages"][-1]["status"], "failed")
        self.assertFalse(os.path.exists(os.path.join(self.dir.name, "ev", "tree")))

    def test_unreadable_directory_in_the_tree_is_a_named_failure(self):
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        root = os.path.join(self.dir.name, "tr")
        os.makedirs(os.path.join(root, "locked"))
        open(os.path.join(root, "locked", "f"), "w").close()
        os.chmod(os.path.join(root, "locked"), 0)
        try:
            with self.assertRaises(ba.AcquisitionError) as caught:
                ba.tree_digest(root)
        finally:
            os.chmod(os.path.join(root, "locked"), 0o700)
        self.assertEqual(caught.exception.kind, "filesystem")

    def test_digest_order_is_utf16_not_code_point_order(self):
        files = {"a\uff5e": (1, "0" * 64, False), "a\U0001F600": (1, "1" * 64, False), "b": (1, "2" * 64, False)}
        order = [line.split("  ")[-1].strip() for line in ba.tree_lines(files)]
        self.assertEqual(order, ["a\U0001F600", "a\uff5e", "b"])  # code point order would put U+FF5E first
        self.assertEqual(sorted(files), ["a\uff5e", "a\U0001F600", "b"])

    def node_binary(self):
        import shutil

        found = shutil.which("node") or os.path.expanduser("~/.cache/signport/node-v22.19.0-darwin-arm64/bin/node")
        if os.path.exists(found):
            return found
        if os.environ.get("SIGNPORT_REQUIRE_NODE") == "1":
            self.fail("SIGNPORT_REQUIRE_NODE=1 and no node binary was found")
        self.skipTest("node unavailable (set SIGNPORT_REQUIRE_NODE=1 to make this an error)")

    def test_python_and_node_agree_on_a_tree_with_non_ascii_names(self):
        node = self.node_binary()
        tree = os.path.join(self.dir.name, "cmp")
        for name, data, mode in (("a\uff5e", b"1", 0o644), ("a\U0001F600", b"2", 0o755), ("b/c", b"3", 0o644), ("Zb", b"4", 0o644), ("z", b"5", 0o600)):
            path = os.path.join(tree, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(data)
            os.chmod(path, mode)
        digest, _ = ba.tree_digest(tree)
        script = "import {hashTree} from './apps/extension/tests/browser/identity.mjs';const r=await hashTree(process.argv[1]);console.log(r.digest ?? r.treeDigest);"
        out = subprocess.run([node, "--input-type=module", "-e", script, tree], cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr[:300])
        self.assertEqual(out.stdout.strip(), digest)

    def test_the_runtime_loader_rejects_the_acquisition_record(self):
        node = self.node_binary()
        script = "import {loadApproved} from './apps/extension/tests/browser/identity.mjs';try{const r=await loadApproved(process.argv[1]);console.log('ACCEPTED',JSON.stringify(r).slice(0,80));}catch(e){console.log('REJECTED');}"
        out = subprocess.run([node, "--input-type=module", "-e", script, REAL_IDENTITY], cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.stdout.strip().split()[0] if out.stdout.strip() else "", "REJECTED", out.stdout + out.stderr[:200])

    def test_declared_crc32c_and_exact_urls_are_required(self):
        identity = ba.load_identity(REAL_IDENTITY)
        for mutate in (
            lambda i: i["source"].pop("crc32cBase64"),
            lambda i: i["source"].update(archiveUrl="https://storage.googleapis.com/other/x.zip"),
            lambda i: i["source"].update(metadataUrl="https://example.org/156.0.8078.4.json"),
            lambda i: i["source"].update(archiveUrl=i["source"]["archiveUrl"] + "?x=1"),
        ):
            broken = copy.deepcopy(identity)
            mutate(broken)
            path = os.path.join(self.dir.name, "bad.json")
            json.dump(broken, open(path, "w"))
            with self.assertRaises(ba.Mismatch):
                ba.load_identity(path)

    def test_remote_text_is_bounded_and_dates_are_not_split(self):
        self.assertLessEqual(len(ba.clip("x" * 1000)), 83)
        kept = ba.record_headers({"date": ["Wed, 16 Dec 2026 01:07:31 GMT"], "retry-after": ["Wed, 16 Dec 2026 01:07:31 GMT"], "server": ["x" * 500]})
        self.assertEqual(kept["date"], ["Wed, 16 Dec 2026 01:07:31 GMT"])
        self.assertLessEqual(len(kept["server"][0]), 123)

    def test_observed_object_metadata_is_kept_when_it_differs(self):
        identity = ba.load_identity(REAL_IDENTITY)

        class Fake:
            def get_json(_, url):
                if "chrome-for-testing/" in url:
                    return {"version": identity["browser"]["version"], "revision": identity["browser"]["chromiumSourceRevision"], "downloads": {"chrome": [{"platform": "linux64", "url": identity["source"]["archiveUrl"]}]}}
                return {"generation": "999", "size": "1"}

        record = ba.new_record(identity)
        with self.assertRaises(ba.Mismatch):
            ba.verify_remote_metadata(Fake(), identity, record)
        self.assertEqual(record["object"]["generation"], "999")

    def test_extracted_modes_are_set_by_descriptor_and_exact(self):
        record, work = self.run_acquire()
        modes = {n: stat.S_IMODE(os.stat(os.path.join(work, "tree/chrome-linux64", n)).st_mode) for n in ("chrome", "data.pak")}
        self.assertEqual(modes, {"chrome": 0o755, "data.pak": 0o644})


GOOD_MD5 = "D6KeKI8XxyrsWr0noqMHcQ=="
GOOD_CRC = "pwhCQg=="
GEN = "1790731355934588"


class Headers(Case):
    """The failure mode of the first remote run: the same header name repeated on several lines."""

    def source(self):
        return {"generation": GEN, "md5Base64": GOOD_MD5, "crc32cBase64": GOOD_CRC}

    def check(self, headers):
        record = {"download": {}}
        ba.check_transfer_headers(headers, self.source(), record)
        return record

    def test_repeated_lines_are_all_read(self):
        record = self.check({"x-goog-generation": [GEN], "x-goog-hash": ["crc32c=" + GOOD_CRC, "md5=" + GOOD_MD5]})
        self.assertEqual(set(record["download"]["transferChecksums"]), {"md5", "crc32c"})

    def test_a_dictionary_comprehension_would_have_lost_one(self):
        lines = [("X-Goog-Hash", "crc32c=" + GOOD_CRC), ("X-Goog-Hash", "md5=" + GOOD_MD5)]
        collapsed = {k.lower(): v for k, v in lines}
        with self.assertRaises(ba.Mismatch):
            self.check({"x-goog-generation": [GEN], "x-goog-hash": [collapsed["x-goog-hash"]]})

    def test_comma_separated_and_case_and_whitespace(self):
        self.check({"x-goog-generation": [" " + GEN + " "], "x-goog-hash": [f" CRC32C={GOOD_CRC} , MD5={GOOD_MD5} "]})

    def test_real_fetcher_collects_repeated_lines(self):
        import email.message

        message = email.message.Message()
        message["X-Goog-Hash"] = "crc32c=" + GOOD_CRC
        message["x-goog-hash"] = "md5=" + GOOD_MD5
        message["X-Goog-Generation"] = GEN

        class Response:
            headers = message

        collected = ba.Fetcher.collect(Response)
        self.assertEqual(sorted(ba.goog_hashes(collected)), ["crc32c", "md5"])
        self.check(collected)

    def test_conflicting_checksums_fail_closed(self):
        for lines in (["md5=" + GOOD_MD5, "md5=AAAAAAAAAAAAAAAAAAAAAA==", "crc32c=" + GOOD_CRC], ["md5=" + GOOD_MD5, "crc32c=" + GOOD_CRC, "crc32c=AAAAAA=="]):
            with self.assertRaises(ba.Mismatch):
                self.check({"x-goog-generation": [GEN], "x-goog-hash": lines})

    def test_missing_checksum_is_not_verification(self):
        for lines in (["md5=" + GOOD_MD5], ["crc32c=" + GOOD_CRC], []):
            with self.assertRaises(ba.Mismatch):
                self.check({"x-goog-generation": [GEN], "x-goog-hash": lines})

    def test_wrong_checksum_and_malformed_value(self):
        for lines in (["md5=AAAAAAAAAAAAAAAAAAAAAA==", "crc32c=" + GOOD_CRC], ["garbage"]):
            with self.assertRaises(ba.Mismatch):
                self.check({"x-goog-generation": [GEN], "x-goog-hash": lines})

    def test_ambiguous_or_missing_generation(self):
        for value in ([GEN, "1"], [], ["1"]):
            with self.assertRaises(ba.Mismatch):
                self.check({"x-goog-generation": value, "x-goog-hash": ["md5=" + GOOD_MD5, "crc32c=" + GOOD_CRC]})
        self.check({"x-goog-generation": [GEN, GEN], "x-goog-hash": ["md5=" + GOOD_MD5, "crc32c=" + GOOD_CRC]})

    def test_recorded_response_headers_are_an_allow_list(self):
        kept = ba.record_headers({"set-cookie": ["secret"], "authorization": ["x"], "x-goog-generation": [GEN], "retry-after": ["5"]})
        self.assertEqual(sorted(kept), ["retry-after", "x-goog-generation"])


class FailureDiagnostics(Case):
    def run_failing(self, fetcher):
        identity = ba.load_identity(REAL_IDENTITY)
        record = ba.new_record(identity)
        with self.assertRaises((ba.Mismatch, ba.AcquisitionError)) as caught:
            ba.acquire(identity, os.path.join(self.dir.name, f"f{self.counter}"), fetcher, None, record)
        return record, caught.exception

    def test_http_error_is_classified_with_url_and_safe_headers(self):
        import io
        import urllib.error

        class Boom(ba.Fetcher):
            def __init__(self):
                pass

            def open(self, url):
                try:
                    raise urllib.error.HTTPError(url, 429, "Too Many Requests", {"Retry-After": "7", "Set-Cookie": "secret"}, io.BytesIO(b"body"))
                except urllib.error.HTTPError as error:
                    seen = {k.lower(): [v] for k, v in error.headers.items()}
                    raise ba.AcquisitionError("http", f"HTTP {error.code} for {url}; headers {ba.json.dumps(ba.record_headers(seen))}") from None

        record, error = self.run_failing(Boom())
        self.assertEqual(error.kind, "http")
        self.assertIn("429", str(error))
        self.assertIn("retry-after", str(error))
        self.assertNotIn("secret", str(error))
        self.assertEqual([s["name"] for s in record["stages"]], ["version-metadata"])

    def test_real_fetcher_classifies_http_tls_and_network(self):
        import email.message
        import io
        import urllib.error

        def message(items):
            built = email.message.Message()
            for key, value in items.items():
                built[key] = value
            return built

        fetcher = ba.Fetcher()
        cases = (
            (urllib.error.HTTPError("https://x/y", 503, "Service Unavailable", message({"Retry-After": "3", "Set-Cookie": "s"}), io.BytesIO(b"")), "http"),
            (urllib.error.URLError(ba.ssl.SSLCertVerificationError("bad cert")), "tls"),
            (urllib.error.URLError(OSError("unreachable")), "network"),
            (TimeoutError("slow"), "network"),
        )
        for raised, kind in cases:
            def boom(*_a, _r=raised, **_k):
                raise _r

            fetcher.opener.open = boom
            with self.assertRaises(ba.AcquisitionError) as caught:
                fetcher.open("https://x/y")
            self.assertEqual(caught.exception.kind, kind)
            self.assertNotIn("Set-Cookie", str(caught.exception))
            self.assertNotIn("secret", str(caught.exception))

    def test_failure_keeps_completed_stages_and_the_failed_one(self):
        class Meta:
            def get_json(_, url):
                if "chrome-for-testing/" in url:
                    identity = ba.load_identity(REAL_IDENTITY)
                    return {"version": identity["browser"]["version"], "revision": identity["browser"]["chromiumSourceRevision"], "downloads": {"chrome": [{"platform": "linux64", "url": identity["source"]["archiveUrl"]}]}}
                raise ba.AcquisitionError("http", "HTTP 403 for object metadata")

        record, error = self.run_failing(Meta())
        ba.finish(record, "error", error.kind, str(error))
        self.assertEqual(record["failedStage"], "object-metadata")
        self.assertEqual([(s["name"], s["status"]) for s in record["stages"]], [("version-metadata", "ok"), ("object-metadata", "failed")])
        self.assertIs(record["browserExecuted"], False)
        self.assertEqual(record["runtimeAuthorization"], "none")
        self.assertEqual(record["failureKind"], "http")
        self.assertTrue(ba.validate_evidence(record))

    def test_mismatch_is_distinct_from_operational_error_in_the_cli_record(self):
        ident = os.path.join(self.dir.name, "id.json")
        self.identity["archive"]["sha256"] = "3" * 64
        json.dump(self.identity, open(ident, "w"))
        evidence = os.path.join(self.dir.name, "m.json")
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "browser_acquire.py"), "--identity", ident, "--work", os.path.join(self.dir.name, "mw"), "--evidence", evidence, "--archive", self.archive], capture_output=True, text=True, timeout=60)
        record = json.load(open(evidence))
        self.assertEqual((out.returncode, record["status"], record["failureKind"], record["failedStage"]), (1, "mismatch", "identity", "archive-verification"))
        self.assertIn("failure: identity at stage archive-verification", out.stdout)
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "browser_acquire.py"), "--identity", os.path.join(self.dir.name, "none.json"), "--work", os.path.join(self.dir.name, "w2"), "--evidence", evidence], capture_output=True, text=True, timeout=60)
        record = json.load(open(evidence))
        self.assertEqual((out.returncode, record["status"], record["failureKind"]), (1, "error", "internal"))

    def test_stale_success_evidence_is_removed_before_a_new_run(self):
        evidence = os.path.join(self.dir.name, "stale.json")
        json.dump({"status": "match", "browserExecuted": False, "runtimeAuthorization": "none"}, open(evidence, "w"))
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "browser_acquire.py"), "--identity", os.path.join(self.dir.name, "none.json"), "--work", os.path.join(self.dir.name, "w3"), "--evidence", evidence], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 1)
        self.assertNotEqual(json.load(open(evidence))["status"], "match")

    def test_evidence_with_missing_stage_is_rejected(self):
        record, _ = self.run_acquire()
        self.assertEqual(ba.validate_evidence(record), [])
        broken = copy.deepcopy(record)
        broken["download"] = {}
        del broken["stages"][-1]
        self.assertTrue(ba.validate_evidence(broken))
        broken = copy.deepcopy(record)
        broken["stages"][2]["status"] = "failed"
        self.assertTrue(ba.validate_evidence(broken))


class Evidence(Case):
    def test_incomplete_evidence_is_rejected(self):
        record, _ = self.run_acquire()
        for section, field in (("archive", "sha256"), ("tree", "digest"), ("tree", "files")):
            broken = copy.deepcopy(record)
            del broken[section][field]
            self.assertTrue(ba.validate_evidence(broken), (section, field))
        for key, value in (("status", "incomplete"), ("browserExecuted", True), ("runtimeAuthorization", "runtime")):
            broken = copy.deepcopy(record)
            broken[key] = value
            self.assertTrue(ba.validate_evidence(broken), key)

    def run_cli(self, *extra):
        evidence = os.path.join(self.dir.name, f"e{self.counter}.json")
        self.counter += 1
        work = os.path.join(self.dir.name, f"cli{self.counter}")
        ident = os.path.join(self.dir.name, "id.json")
        json.dump(self.identity, open(ident, "w"))
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "browser_acquire.py"), "--identity", ident, "--work", work, "--evidence", evidence, "--archive", self.archive, *extra], capture_output=True, text=True, timeout=60)
        return out, json.load(open(evidence))

    def test_cli_success_and_failure_exit_codes_and_records(self):
        out, record = self.run_cli()
        self.assertEqual(out.returncode, 0)
        self.assertEqual(record["status"], "match")
        self.assertIn("browser executed: **False**", out.stdout)
        self.identity["archive"]["sha256"] = "2" * 64
        out, record = self.run_cli()
        self.assertEqual(out.returncode, 1)
        self.assertEqual(record["status"], "mismatch")
        self.assertIs(record["browserExecuted"], False)
        self.assertEqual(record["runtimeAuthorization"], "none")

    def test_unexpected_exception_is_a_failure_with_evidence(self):
        evidence = os.path.join(self.dir.name, "x.json")
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "browser_acquire.py"), "--identity", os.path.join(self.dir.name, "missing.json"), "--work", os.path.join(self.dir.name, "wx"), "--evidence", evidence], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 1)
        self.assertEqual(json.load(open(evidence))["status"], "error")


class RuntimeStaysBlocked(unittest.TestCase):
    """A successful acquisition changes nothing that could start a browser."""

    def test_runtime_record_holds_only_the_accepted_identity_and_is_distinct_from_the_acquisition_record(self):
        approved = json.load(open(APPROVED, encoding="utf-8"))["approved"]
        identity = json.load(open(REAL_IDENTITY, encoding="utf-8"))
        self.assertEqual(len(approved), 1)
        entry = approved[0]
        self.assertEqual((entry["platform"], entry["version"], entry["revision"]), ("linux64", "156.0.8078.4", "1248"))
        self.assertEqual((entry["archiveSha256"], entry["archiveBytes"], entry["treeDigest"], entry["executable"]),
                         (identity["archive"]["sha256"], identity["archive"]["bytes"], identity["tree"]["digest"], identity["tree"]["executable"]))
        self.assertNotEqual(os.path.abspath(REAL_IDENTITY), os.path.abspath(APPROVED))

    def test_acquisition_tool_never_names_the_runtime_record_or_runs_programs(self):
        source = open(os.path.join(HERE, "browser_acquire.py"), encoding="utf-8").read()
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))
        for forbidden in ("subprocess", "os.system", "os.exec", "os.spawn", "Popen", "approved-browser", "approved_browser"):
            self.assertNotIn(forbidden, code, forbidden)

    def test_the_browser_runner_does_not_read_the_acquisition_record(self):
        for name in ("run.mjs", "runner.mjs", "identity.mjs", "driver.mjs"):
            text = open(os.path.join(ROOT, "apps/extension/tests/browser", name), encoding="utf-8").read()
            self.assertNotIn("acquisition-identity", text, name)

    def test_the_runner_still_refuses_with_an_empty_runtime_record(self):
        node = os.path.expanduser("~/.cache/signport/node-v22.19.0-darwin-arm64/bin/node")
        if not os.path.exists(node):
            self.skipTest("node unavailable")
        result = subprocess.run([node, "tests/browser/run.mjs"], cwd=os.path.join(ROOT, "apps/extension"), capture_output=True, text=True, timeout=60, env={"PATH": os.path.dirname(node) + ":/usr/bin:/bin"})
        self.assertEqual(result.returncode, 2, result.stderr[:200])


class AcquisitionStepExitStatus(unittest.TestCase):
    """Runs the real step script of scaffold.yml with a stand-in for browser_acquire.py: the job must follow the tool."""

    def script(self):
        import textwrap

        text = open(os.path.join(ROOT, ".github/workflows/scaffold.yml"), encoding="utf-8").read()
        start = text.index("name: Download, verify and inspect")
        body = text[text.index("run: |\n", start) + 7 : text.index("\n  # P2 D6", start)]
        return textwrap.dedent(body)

    def run_step(self, tool_exit, summary_ok=True, record_status="match"):
        with tempfile.TemporaryDirectory() as scratch:
            shim = os.path.join(scratch, "bin")
            os.makedirs(shim)
            real = sys.executable
            with open(os.path.join(shim, "python3"), "w") as handle:
                handle.write(
                    "#!/bin/bash\n"
                    'if [[ "$*" == *browser_acquire.py* ]]; then\n'
                    '  while [ $# -gt 0 ]; do [ "$1" = --evidence ] && ev="$2"; shift; done\n'
                    f'  echo "### Browser acquisition"; echo \'{{"status": "{record_status}", "browserExecuted": false, "runtimeAuthorization": "none"}}\' > "$ev"\n'
                    f"  exit {tool_exit}\n"
                    "fi\n"
                    f'exec "{real}" "$@"\n'
                )
            os.chmod(os.path.join(shim, "python3"), 0o755)
            temp = os.path.join(scratch, "tmp")
            os.makedirs(temp)
            summary = os.path.join(scratch, "summary.md") if summary_ok else os.path.join(scratch, "missing-dir", "summary.md")
            env = {"PATH": shim + ":/usr/bin:/bin", "RUNNER_TEMP": temp, "GITHUB_STEP_SUMMARY": summary, "HOME": scratch}
            result = subprocess.run(["bash", "-e", "-c", self.script()], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
            return result, (open(summary).read() if os.path.exists(summary) else "")

    def test_success_prints_to_log_and_summary(self):
        result, summary = self.run_step(0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("### Browser acquisition", result.stdout)
        self.assertIn("### Browser acquisition", summary)

    def test_failed_acquisition_fails_the_step_and_is_visible_in_the_log(self):
        result, summary = self.run_step(1, record_status="mismatch")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("### Browser acquisition", result.stdout)
        self.assertIn('"status": "mismatch"', result.stdout)
        self.assertIn("### Browser acquisition", summary)

    def test_failed_summary_write_fails_even_a_successful_acquisition(self):
        result, _ = self.run_step(0, summary_ok=False)
        self.assertNotEqual(result.returncode, 0)

    def test_a_successful_tool_exit_with_a_mismatch_record_still_fails_the_step(self):
        result, _ = self.run_step(0, record_status="mismatch")
        self.assertNotEqual(result.returncode, 0)

    def test_a_matching_record_with_a_failing_tool_is_still_a_failure(self):
        result, _ = self.run_step(3, record_status="match")
        self.assertNotEqual(result.returncode, 0)


class WorkflowKeepsRuntimeInactive(unittest.TestCase):
    """Text-level guards on the CI files (no YAML parser in the standard library); behaviour is covered above."""

    def job(self, name):
        text = open(os.path.join(ROOT, ".github/workflows/scaffold.yml"), encoding="utf-8").read()
        start = text.index(f"\n  {name}:\n")
        following = [text.index(f"\n  {n}:\n", start + 1) for n in ("integration", "hub", "desktop", "engine") if f"\n  {n}:\n" in text and text.index(f"\n  {n}:\n") > start]
        marker = text.find("\n  # P2 D6", start)
        end = min([marker] + following) if marker > 0 else min(following)
        return text[start:end]

    def test_acquisition_job_is_isolated_and_cannot_run_a_browser(self):
        job = self.job("browser-acquisition")
        for required in ("runs-on: ubuntu-24.04", "contents: read", "persist-credentials: false", "tools/ci/browser_acquire.py", "RUNNER_ENVIRONMENT"):
            self.assertIn(required, job)
        for forbidden in ("sudo", "unshare", "apparmor", "chrome-linux64/chrome ", "--no-sandbox", "playwright", "pnpm", "secrets.", "GITHUB_TOKEN", "pull_request_target", "actions/cache", "upload-artifact", "download-artifact", "docker"):
            self.assertNotIn(forbidden, job, forbidden)

    def test_no_workflow_has_a_runtime_phase_or_new_trigger(self):
        directory = os.path.join(ROOT, ".github/workflows")
        for name in os.listdir(directory):
            text = open(os.path.join(directory, name), encoding="utf-8").read()
            self.assertNotIn("pull_request_target", text.replace("Never switch to pull_request_target", ""), name)
            for forbidden in ("preflight.sh", "signport-cft.apparmor", "apparmor_parser", "--no-sandbox", "unshare", "unprivileged_userns"):
                if name in ("standin-campaign.yml", "browser-campaign.yml") and forbidden == "unprivileged_userns":
                    continue  # read-only sysctl facts of the two campaigns; asserted in test_browser_runtime_prep
                self.assertNotIn(forbidden, text, (name, forbidden))

    def test_the_apparmor_template_is_the_reviewed_one_and_only_the_browser_campaign_loads_it(self):
        profile = open(os.path.join(ROOT, "apps/extension/tests/browser/linux/signport-cft.apparmor.in"), encoding="utf-8").read()
        self.assertIn("Loaded ONLY by the Browser campaign workflow", profile)
        body = "\n".join(l for l in profile.splitlines() if not l.lstrip().startswith("#"))
        self.assertEqual(body.count("userns,"), 1)
        self.assertNotIn("capability", body)
        self.assertIn("@@CFT_ROOT@@/chrome-linux64/chrome", body)
        self.assertNotIn("*", body)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "apps/extension/tests/browser/linux/preflight.sh")))

    def test_acquisition_record_is_not_referenced_by_the_extension_scripts(self):
        for directory in ("apps/extension/src", "apps/extension/scripts", "apps/extension/tests/browser"):
            for current, _d, names in os.walk(os.path.join(ROOT, directory)):
                for name in names:
                    if name == "acquisition-identity.json" or not name.endswith((".ts", ".mjs", ".js", ".json")):
                        continue
                    with open(os.path.join(current, name), encoding="utf-8") as handle:
                        self.assertNotIn("acquisition-identity", handle.read(), name)


if __name__ == "__main__":
    unittest.main()
