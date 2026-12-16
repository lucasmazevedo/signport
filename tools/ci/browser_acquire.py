#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Acquisition-only verification of the Chrome for Testing linux64 archive (plan P3, P3-Q10).

It downloads the exact archive generation, checks it against the maintainer's acquisition identity, inspects the
archive before extracting anything, extracts only regular files, and recomputes the digest of the extracted tree with
the algorithm of apps/extension/tests/browser/identity.mjs. NOTHING extracted is executed, opened as a program or
given different permissions, and the result authorizes nothing: running a browser needs the separate approval
recorded in the separate runtime approval record, which this tool never reads or writes. A mismatch is a failure; the expected
identity is never updated and no other version or mirror is tried. Standard library only.

    python3 -I tools/ci/browser_acquire.py --identity FILE --work DIR --evidence FILE   (downloads)
    python3 -I tools/ci/browser_acquire.py --identity FILE --work DIR --evidence FILE --archive ARCHIVE  (offline)
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import platform
import posixpath
import re
import shutil
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone

SHA256 = re.compile(r"^[0-9a-f]{64}$")
# The official archive carries 0644, 0755 and, for deb.deps and rpm.deps, 0600 (owner-only, not executable).
ALLOWED_FILE_MODES = {0o600, 0o644, 0o755}
CHUNK = 1 << 20
# Leaves room, inside the 25 minute job, for inspection, extraction, hashing and evidence publication.
DOWNLOAD_DEADLINE = 900


class Mismatch(Exception):
    """The archive, the object or the tree is not the approved one."""


class AcquisitionError(Exception):
    """An operational failure (HTTP, TLS, network, file system), not an identity difference. `kind` names it."""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


SAFE_RESPONSE_HEADERS = ("retry-after", "content-type", "content-length", "x-goog-generation", "x-guploader-uploadid", "server", "date", "www-authenticate")


def clip(value, limit=80):
    """Remote text is bounded before it reaches a message or an evidence record."""
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."


def header_values(headers, name, split=True):
    """Every value of a header, however it arrived: a list of repeated lines, one line, or comma separated.
    Headers whose value is not a list (a date, a retry time) are kept whole when `split` is false."""
    raw = headers.get(name.lower(), []) if isinstance(headers, dict) else []
    if isinstance(raw, str):
        raw = [raw]
    if not split:
        return [line.strip() for line in raw if line.strip()]
    return [part.strip() for line in raw for part in line.split(",") if part.strip()]


def singleton_header(headers, name):
    """One value, or None when absent. Two different values are ambiguous and fail closed."""
    values = set(header_values(headers, name))
    if len(values) > 1:
        raise Mismatch(f"conflicting {name} values")
    return next(iter(values), None)


def goog_hashes(headers):
    """x-goog-hash as {algorithm: base64}. Repeated lines, comma separated lines and case differences are all read;
    two different values for one algorithm fail closed."""
    found = {}
    for item in header_values(headers, "x-goog-hash"):
        algorithm, separator, value = item.partition("=")
        algorithm = algorithm.strip().lower()
        if not separator or not algorithm:
            raise Mismatch("malformed x-goog-hash value")
        value = value.strip()
        if found.setdefault(algorithm, value) != value:
            raise Mismatch(f"conflicting {algorithm} checksums in x-goog-hash")
    return found


def record_headers(response_headers):
    """The response headers worth keeping in evidence: an allow-list, never cookies or authentication data."""
    return {name: [clip(v, 120) for v in header_values(response_headers, name, split=False)] for name in SAFE_RESPONSE_HEADERS if header_values(response_headers, name, split=False)}


def load_identity(path):
    with open(path, encoding="utf-8") as handle:
        identity = json.load(handle)
    if identity.get("authorization") != "acquisition-only":
        raise Mismatch("the identity record is not marked acquisition-only")
    needed = {
        "browser": ["platform", "version", "chromiumSourceRevision"],
        "source": ["metadataUrl", "archiveUrl", "bucket", "object", "generation", "metageneration", "md5Base64", "crc32cBase64"],
        "archive": ["sha256", "bytes", "entries", "files", "directories"],
        "tree": ["root", "executable", "files", "bytes", "digest"],
    }
    for section, fields in needed.items():
        for field in fields:
            if identity.get(section, {}).get(field) in (None, ""):
                raise Mismatch(f"the identity record lacks {section}.{field}")
    for value in (identity["archive"]["sha256"], identity["tree"]["digest"]):
        if not SHA256.match(value):
            raise Mismatch("an identity digest is not a SHA-256")
    source = identity["source"]
    for url in (source["metadataUrl"], source["archiveUrl"]):
        if not url.startswith("https://"):
            raise Mismatch("an identity URL is not HTTPS")
    # The URLs must be exactly the ones the bucket, object and version name; nothing else is a supported source.
    if source["archiveUrl"] != f"https://storage.googleapis.com/{source['bucket']}/{source['object']}":
        raise Mismatch("archiveUrl is not the bucket and object it names")
    if source["metadataUrl"] != f"https://googlechromelabs.github.io/chrome-for-testing/{identity['browser']['version']}.json":
        raise Mismatch("metadataUrl is not the version metadata it names")
    return identity


# ---- network (replaceable in tests) ---------------------------------------------------------------------------


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Fetcher:
    """HTTPS with certificate validation, no redirects, bounded time. A redirect or a non-200 answer is a failure."""

    def __init__(self, timeout=30, deadline=DOWNLOAD_DEADLINE):
        self.timeout = timeout
        self.deadline = deadline
        self.opener = urllib.request.build_opener(
            NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context())
        )

    def open(self, url):
        try:
            return self.opener.open(urllib.request.Request(url), timeout=self.timeout)
        except urllib.error.HTTPError as error:
            seen = {name.lower(): error.headers.get_all(name) or [] for name in set(error.headers.keys())} if error.headers else {}
            raise AcquisitionError("http", f"HTTP {error.code} {clip(error.reason)} for {url}; headers {json.dumps(record_headers(seen))}") from None
        except urllib.error.URLError as error:
            reason = error.reason
            kind = "tls" if isinstance(reason, ssl.SSLError) else "network"
            raise AcquisitionError(kind, f"{kind} failure for {url}: {type(reason).__name__}: {clip(reason, 160)}") from None
        except (TimeoutError, OSError) as error:
            raise AcquisitionError("network", f"network failure for {url}: {type(error).__name__}: {str(error)[:160]}") from None

    @staticmethod
    def collect(response):
        collected = {}
        for name in set(key.lower() for key in response.headers.keys()):
            collected[name] = response.headers.get_all(name) or []
        return collected

    def get_json(self, url):
        with self.open(url) as response:
            if response.status != 200:
                raise AcquisitionError("http", f"HTTP {response.status} for {url}")
            try:
                return json.loads(response.read(1 << 20))
            except ValueError:
                raise AcquisitionError("metadata", f"{url}: the answer is not JSON") from None

    def download(self, url, destination, expected_size=None, on_headers=None):
        """Stream to `destination`; returns (all response headers by name, sha256, md5 base64, size, effective url).
        With `expected_size`, a different Content-Length is refused before streaming and the stream stops as soon as
        it is longer than that size."""
        started = time.monotonic()
        sha, md5, size = hashlib.sha256(), hashlib.md5(), 0
        with self.open(url) as response:
            if response.status != 200:
                raise AcquisitionError("http", f"HTTP {response.status} for {url}")
            headers = self.collect(response)
            if on_headers:
                on_headers(headers)
            if expected_size is not None:
                declared = header_values(headers, "content-length")
                if declared and declared != [str(expected_size)]:
                    raise AcquisitionError("download", f"Content-Length {clip(declared)} is not the approved size {expected_size}")
            try:
                with open(destination, "wb") as out:
                    while chunk := response.read(CHUNK):
                        if time.monotonic() - started > self.deadline:
                            raise AcquisitionError("download", "the download exceeded its time limit")
                        sha.update(chunk)
                        md5.update(chunk)
                        size += len(chunk)
                        if expected_size is not None and size > expected_size:
                            raise AcquisitionError("download", f"the stream is longer than the approved {expected_size} bytes")
                        out.write(chunk)
            except (TimeoutError, OSError, http.client.HTTPException) as error:
                raise AcquisitionError("download", f"download interrupted after {size} bytes: {type(error).__name__}: {str(error)[:120]}") from None
            return headers, sha.hexdigest(), base64.b64encode(md5.digest()).decode(), size, response.geturl()


def hash_file(path):
    sha, md5, size = hashlib.sha256(), hashlib.md5(), 0
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK):
            sha.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    return sha.hexdigest(), base64.b64encode(md5.digest()).decode(), size


# ---- archive ---------------------------------------------------------------------------------------------------


def inspect_archive(path, identity):
    """Every entry is checked BEFORE anything is extracted. Returns the list of (info, is_dir)."""
    root = identity["tree"]["root"]
    entries, seen = [], set()
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            name = info.filename
            if not name or name.startswith("/") or "\\" in name or "\x00" in name or re.match(r"^[A-Za-z]:", name):
                raise Mismatch(f"unsafe entry name {name[:60]!r}")
            parts = name.rstrip("/").split("/")
            if ".." in parts or "." in parts or "" in parts:
                raise Mismatch(f"unsafe entry path {name[:60]!r}")
            normal = posixpath.normpath(name)
            if normal in seen:
                raise Mismatch(f"duplicate entry {normal[:60]!r}")
            seen.add(normal)
            if parts[0] != root:
                raise Mismatch(f"unexpected root directory {parts[0][:40]!r}")
            if info.flag_bits & 0x1:
                raise Mismatch(f"encrypted entry {name[:60]!r}")
            mode = (info.external_attr >> 16) & 0xFFFF
            kind = stat.S_IFMT(mode)
            if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                raise Mismatch(f"setuid, setgid or sticky entry {name[:60]!r}")
            if info.is_dir():
                if kind not in (0, stat.S_IFDIR):
                    raise Mismatch(f"directory entry with another type {name[:60]!r}")
                entries.append((info, True))
                continue
            if kind == stat.S_IFLNK:
                raise Mismatch(f"symbolic link {name[:60]!r}")
            if kind not in (0, stat.S_IFREG):
                raise Mismatch(f"special file {name[:60]!r}")
            if (mode & 0o777) not in ALLOWED_FILE_MODES:
                raise Mismatch(f"unexpected permissions {oct(mode & 0o777)} on {name[:60]!r}")
            entries.append((info, False))
    files = sum(1 for _, is_dir in entries if not is_dir)
    expected = identity["archive"]
    if (len(entries), files, len(entries) - files) != (expected["entries"], expected["files"], expected["directories"]):
        raise Mismatch(f"archive has {len(entries)} entries ({files} files), not the approved inventory")
    return entries


def extract_archive(path, entries, destination):
    """Regular files only, into an empty private directory. File modes are exactly the ones the archive states;
    directories are created 0700 whatever the archive says (their special bits were refused at inspection)."""
    os.makedirs(destination, mode=0o700)
    base = os.path.realpath(destination)
    with zipfile.ZipFile(path) as archive:
        for info, is_dir in entries:
            target = os.path.realpath(os.path.join(base, info.filename))
            if target != base and not target.startswith(base + os.sep):
                raise Mismatch("an entry would be written outside the extraction directory")
            if is_dir:
                os.makedirs(target, mode=0o700, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as out, archive.open(info) as source:
                while chunk := source.read(CHUNK):
                    out.write(chunk)
                out.flush()
                # By descriptor, before the file is closed: no path can be swapped in between.
                os.fchmod(out.fileno(), (info.external_attr >> 16) & 0o777)


def tree_digest(directory):
    """The algorithm of identity.mjs hashTree: sorted `sha256  bytes  x|-  path` lines, hashed. Regular files only."""
    files = {}
    def unreadable(error):
        raise AcquisitionError("filesystem", f"cannot read the extracted tree: {type(error).__name__}: {clip(error)}")

    for current, _dirs, names in os.walk(directory, followlinks=False, onerror=unreadable):
        for name in names:
            path = os.path.join(current, name)
            status = os.lstat(path)
            if not stat.S_ISREG(status.st_mode):
                raise Mismatch(f"{os.path.relpath(path, directory)}: not a regular file")
            sha, _md5, size = hash_file(path)
            files[os.path.relpath(path, directory).replace(os.sep, "/")] = (size, sha, bool(status.st_mode & 0o111))
        for name in _dirs:
            if os.path.islink(os.path.join(current, name)):
                raise Mismatch(f"{name}: a symbolic link")
    return hashlib.sha256("".join(tree_lines(files)).encode("utf-8")).hexdigest(), files


def tree_lines(files):
    """The lines the digest covers, in the order of the JavaScript default sort (UTF-16 code units)."""
    return [f"{files[p][1]}  {files[p][0]}  {'x' if files[p][2] else '-'}  {p}\n" for p in sorted(files, key=lambda p: p.encode("utf-16-be", "surrogatepass"))]


# ---- orchestration ---------------------------------------------------------------------------------------------


STAGES = ("version-metadata", "object-metadata", "archive-download", "archive-verification", "archive-inspection", "extraction", "tree-verification", "evidence-validation")


def begin(record, name):
    """Mark the previous stage done and open `name`; a stage left running when an error escapes is the failed one."""
    for item in record["stages"]:
        if item["status"] == "running":
            item["status"] = "ok"
    record["stages"].append({"name": name, "status": "running"})


def finish(record, status, kind=None, error=None):
    """Close the record for the outcome. Only `match` is a success; the failed stage is the one still running."""
    for item in record["stages"]:
        if item["status"] == "running":
            item["status"] = "ok" if status == "match" else "failed"
            if status != "match":
                record["failedStage"] = item["name"]
    record["status"] = status
    if status != "match":
        if "failedStage" not in record and record["stages"]:
            record["failedStage"] = record["stages"][-1]["name"]
        record["failureKind"] = kind
        record["error"] = error
    record["browserExecuted"] = False
    record["runtimeAuthorization"] = "none"


def new_record(identity=None):
    record = {
        "schema": 2,
        "browserExecuted": False,
        "runtimeAuthorization": "none",
        "status": "incomplete",
        "stages": [],
        "retrievedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runner": {
            key: os.environ.get(key, "")
            for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "GITHUB_WORKFLOW", "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")
        }
        | {"machine": platform.machine(), "system": platform.system()},
    }
    if identity:
        record["expected"] = {"version": identity["browser"]["version"], "platform": identity["browser"]["platform"]}
    return record


def object_metadata_url(source):
    return f"https://storage.googleapis.com/storage/v1/b/{source['bucket']}/o/{urllib.parse.quote(source['object'], safe='')}"


def verify_remote_metadata(fetcher, identity, record):
    expected_browser, source = identity["browser"], identity["source"]
    stages = record.get("stages") is not None
    if stages:
        begin(record, "version-metadata")
    document = fetcher.get_json(source["metadataUrl"])
    if document.get("version") != expected_browser["version"]:
        raise Mismatch(f"metadata version {clip(repr(document.get('version')))}")
    if str(document.get("revision")) != expected_browser["chromiumSourceRevision"]:
        raise Mismatch(f"metadata Chromium source revision {clip(repr(document.get('revision')))}")
    urls = [d.get("url") for d in document.get("downloads", {}).get("chrome", []) if d.get("platform") == expected_browser["platform"]]
    if urls != [source["archiveUrl"]]:
        raise Mismatch("the metadata does not name exactly the approved archive URL")
    if stages:
        begin(record, "object-metadata")
    meta = fetcher.get_json(object_metadata_url(source))
    # What was observed is kept even when it differs, so a mismatch can be read from the evidence.
    record["object"] = {k: clip(meta.get(k), 120) for k in ("bucket", "name", "generation", "metageneration", "size", "md5Hash", "crc32c", "contentType") if meta.get(k) is not None}
    for field, expected in (
        ("bucket", source["bucket"]),
        ("name", source["object"]),
        ("generation", source["generation"]),
        ("metageneration", source["metageneration"]),
        ("size", str(identity["archive"]["bytes"])),
        ("md5Hash", source["md5Base64"]),
        ("crc32c", source["crc32cBase64"]),
    ):
        if meta.get(field) != expected:
            raise Mismatch(f"object {field} is {clip(repr(meta.get(field)))}, expected {clip(repr(expected))}")


def check_transfer_headers(headers, source, record):
    """Every checksum header is read in full. A missing MD5 or CRC32C is not verification; a conflict is a failure."""
    generation = singleton_header(headers, "x-goog-generation")
    if generation != source["generation"]:
        raise Mismatch(f"downloaded generation {generation!r}")
    hashes = goog_hashes(headers)
    expected = {"md5": source["md5Base64"], "crc32c": source.get("crc32cBase64")}
    transfer = {}
    for algorithm, value in expected.items():
        if not value:
            continue
        if algorithm not in hashes:
            raise Mismatch(f"the response carries no {algorithm} checksum")
        if hashes[algorithm] != value:
            raise Mismatch(f"the transfer {algorithm} checksum differs")
        transfer[algorithm] = "header matches the approved value"
    record["download"]["transferChecksums"] = transfer


def acquire(identity, work, fetcher=None, archive=None, record=None):
    """Returns the evidence record. Raises Mismatch or AcquisitionError on any difference; `record` (when given) keeps
    every stage completed before the failure. Never executes anything it extracts."""
    if record is None:
        record = new_record(identity)
    source = identity["source"]
    os.makedirs(work, mode=0o700, exist_ok=True)
    if os.listdir(work):
        raise AcquisitionError("filesystem", "the work directory is not empty")
    if archive is None:
        verify_remote_metadata(fetcher, identity, record)
        # The exact generation, not the mutable object URL: an overwritten object cannot be mistaken for the approved one.
        url = f"{source['archiveUrl']}?generation={source['generation']}"
        begin(record, "archive-download")
        part = os.path.join(work, "archive.zip.part")
        record["download"] = {"requestedUrl": url}

        def keep_headers(received):
            record["download"]["responseHeaders"] = record_headers(received)

        try:
            headers, sha, md5, size, effective = fetcher.download(url, part, expected_size=identity["archive"]["bytes"], on_headers=keep_headers)
        except BaseException:
            discard(part)  # a partial download is never left beside the evidence
            raise
        record["download"]["effectiveUrl"] = effective
        if effective != url:
            raise Mismatch("the download was redirected")
        check_transfer_headers(headers, source, record)
        path = os.path.join(work, "archive.zip")
        os.replace(part, path)
    else:
        path = archive
        begin(record, "archive-download")
        sha, md5, size = hash_file(path)
        record["download"] = {"offline": True}
    begin(record, "archive-verification")
    record["archive"] = {"bytes": size, "sha256": sha, "md5Base64": md5}
    if size != identity["archive"]["bytes"]:
        raise Mismatch(f"archive is {size} bytes, approved {identity['archive']['bytes']}")
    if md5 != source["md5Base64"]:
        raise Mismatch("archive MD5 differs from the object metadata")
    if sha != identity["archive"]["sha256"]:
        raise Mismatch("archive SHA-256 differs from the approved digest")
    # Only now, with the archive identity established, is the archive opened.
    begin(record, "archive-inspection")
    entries = inspect_archive(path, identity)
    destination = os.path.join(work, "tree")
    begin(record, "extraction")
    try:
        extract_archive(path, entries, destination)
        begin(record, "tree-verification")
        digest, files = tree_digest(destination)
        tree = identity["tree"]
        total = sum(item[0] for item in files.values())
        record["tree"] = {"files": len(files), "bytes": total, "digest": digest, "executableFiles": sum(1 for item in files.values() if item[2])}
        if len(files) != tree["files"] or total != tree["bytes"]:
            raise Mismatch(f"extracted {len(files)} files and {total} bytes, not the approved inventory")
        if digest != tree["digest"]:
            raise Mismatch("extracted tree digest differs from the approved digest")
        if not files.get(tree["executable"], (0, "", False))[2]:
            raise Mismatch("the approved executable is not an executable file of the tree")
        begin(record, "evidence-validation")
        failures = validate_evidence(record, final=False)
        if failures:
            raise Mismatch("; ".join(failures))
    except BaseException:
        # Only what this operation created: the extracted tree is never left behind as an apparently verified one.
        shutil.rmtree(destination, ignore_errors=True)
        raise
    finish(record, "match")
    return record


def discard(path):
    """Remove one file this operation created; nothing else."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def validate_evidence(record, final=True):
    """Evidence is usable only when it states a complete, matching, non-executing acquisition."""
    failures = []
    if final and record.get("status") != "match":
        failures.append("status is not match")
    if [item.get("name") for item in record.get("stages", [])] != list(STAGES) and record.get("download", {}).get("offline") is not True:
        failures.append("not every acquisition stage ran")
    stages = record.get("stages", [])
    # Before the record is closed the last stage is still running; every earlier one must be ok.
    checked = stages if final else stages[:-1]
    if any(item.get("status") != "ok" for item in checked):
        failures.append("a stage is not ok")
    if record.get("browserExecuted") is not False:
        failures.append("browser execution is not recorded as false")
    if record.get("runtimeAuthorization") != "none":
        failures.append("runtime authorization is not none")
    for section, fields in (("archive", ("bytes", "sha256", "md5Base64")), ("tree", ("files", "bytes", "digest"))):
        for field in fields:
            if record.get(section, {}).get(field) in (None, ""):
                failures.append(f"{section}.{field} missing")
    return failures


def summary_lines(record):
    lines = [
        "### Browser acquisition (acquisition only)",
        f"- status: **{record.get('status')}**; browser executed: **{record.get('browserExecuted')}**; runtime authorization: **{record.get('runtimeAuthorization')}**",
        f"- version {record.get('expected', {}).get('version')} {record.get('expected', {}).get('platform')}; retrieved {record.get('retrievedAt')}",
        f"- runner: run {record.get('runner', {}).get('GITHUB_RUN_ID')} attempt {record.get('runner', {}).get('GITHUB_RUN_ATTEMPT')}, "
        f"{record.get('runner', {}).get('RUNNER_OS')} {record.get('runner', {}).get('RUNNER_ARCH')} ({record.get('runner', {}).get('machine')}), image {record.get('runner', {}).get('ImageOS')} {record.get('runner', {}).get('ImageVersion')}",
        f"- object generation {record.get('object', {}).get('generation')}, size {record.get('archive', {}).get('bytes')}",
        f"- archive SHA-256 `{record.get('archive', {}).get('sha256')}`",
        f"- tree: {record.get('tree', {}).get('files')} files, {record.get('tree', {}).get('bytes')} bytes, digest `{record.get('tree', {}).get('digest')}`",
    ]
    stages = record.get("stages", [])
    if stages:
        lines.append("- stages: " + ", ".join(f"{item['name']}={item['status']}" for item in stages))
    if record.get("error"):
        lines.append(f"- failure: {record.get('failureKind')} at stage {record.get('failedStage')}: {record['error']}")
    lines.append("- Same-object download corroboration only; no publisher signature and no source-to-build provenance is established.")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--identity", required=True)
    parser.add_argument("--work", required=True, help="an empty or new directory (private)")
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--archive", help="verify a local archive instead of downloading (tests only)")
    args = parser.parse_args(argv)
    if os.path.lexists(args.evidence):
        os.unlink(args.evidence)  # a previous result must never be mistaken for this one
    record = new_record()
    code = 1
    try:
        identity = load_identity(args.identity)
        record = new_record(identity)
        acquire(identity, args.work, Fetcher() if args.archive is None else None, args.archive, record)
        failures = validate_evidence(record)
        if failures:
            raise Mismatch("; ".join(failures))
        code = 0
    except Mismatch as error:
        finish(record, "mismatch", "identity", str(error))
    except AcquisitionError as error:
        finish(record, "error", error.kind, str(error))
    except Exception as error:  # a verification that could not finish is a failed verification
        finish(record, "error", "internal", f"{type(error).__name__}: {str(error)[:200]}")
    if code != 0 and record["status"] == "match":
        finish(record, "error", "internal", "evidence validation failed")
    with open(args.evidence, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=1)
        handle.write("\n")
    print("\n".join(summary_lines(record)))
    return code


if __name__ == "__main__":
    sys.exit(main())
