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
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone

SHA256 = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_FILE_MODES = {0o644, 0o755}
CHUNK = 1 << 20


class Mismatch(Exception):
    """The archive, the object or the tree is not the approved one."""


def load_identity(path):
    with open(path, encoding="utf-8") as handle:
        identity = json.load(handle)
    if identity.get("authorization") != "acquisition-only":
        raise Mismatch("the identity record is not marked acquisition-only")
    needed = {
        "browser": ["platform", "version", "chromiumSourceRevision"],
        "source": ["metadataUrl", "archiveUrl", "bucket", "object", "generation", "metageneration", "md5Base64"],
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
    for url in (identity["source"]["metadataUrl"], identity["source"]["archiveUrl"]):
        if not url.startswith("https://"):
            raise Mismatch("an identity URL is not HTTPS")
    return identity


# ---- network (replaceable in tests) ---------------------------------------------------------------------------


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Fetcher:
    """HTTPS with certificate validation, no redirects, bounded time. A redirect or a non-200 answer is a failure."""

    def __init__(self, timeout=30, deadline=1500):
        self.timeout = timeout
        self.deadline = deadline
        self.opener = urllib.request.build_opener(
            NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context())
        )

    def get_json(self, url):
        with self.opener.open(urllib.request.Request(url), timeout=self.timeout) as response:
            if response.status != 200:
                raise Mismatch(f"{url}: HTTP {response.status}")
            return json.loads(response.read(1 << 20))

    def download(self, url, destination):
        """Stream to `destination`; returns (response headers, sha256, md5 base64, size, effective url)."""
        started = time.monotonic()
        sha, md5, size = hashlib.sha256(), hashlib.md5(), 0
        with self.opener.open(urllib.request.Request(url), timeout=self.timeout) as response:
            if response.status != 200:
                raise Mismatch(f"{url}: HTTP {response.status}")
            headers = {key.lower(): value for key, value in response.getheaders()}
            with open(destination, "wb") as out:
                while chunk := response.read(CHUNK):
                    if time.monotonic() - started > self.deadline:
                        raise Mismatch("the download exceeded its time limit")
                    sha.update(chunk)
                    md5.update(chunk)
                    size += len(chunk)
                    out.write(chunk)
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
            if info.is_dir():
                if kind not in (0, stat.S_IFDIR):
                    raise Mismatch(f"directory entry with another type {name[:60]!r}")
                entries.append((info, True))
                continue
            if kind == stat.S_IFLNK:
                raise Mismatch(f"symbolic link {name[:60]!r}")
            if kind not in (0, stat.S_IFREG):
                raise Mismatch(f"special file {name[:60]!r}")
            if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                raise Mismatch(f"setuid, setgid or sticky entry {name[:60]!r}")
            if (mode & 0o777) not in ALLOWED_FILE_MODES:
                raise Mismatch(f"unexpected permissions {oct(mode & 0o777)} on {name[:60]!r}")
            entries.append((info, False))
    files = sum(1 for _, is_dir in entries if not is_dir)
    expected = identity["archive"]
    if (len(entries), files, len(entries) - files) != (expected["entries"], expected["files"], expected["directories"]):
        raise Mismatch(f"archive has {len(entries)} entries ({files} files), not the approved inventory")
    return entries


def extract_archive(path, entries, destination):
    """Regular files only, into an empty private directory, with exactly the modes the archive states."""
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
            os.chmod(target, (info.external_attr >> 16) & 0o777)


def tree_digest(directory):
    """The algorithm of identity.mjs hashTree: sorted `sha256  bytes  x|-  path` lines, hashed. Regular files only."""
    files = {}
    for current, _dirs, names in os.walk(directory, followlinks=False):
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
    lines = "".join(
        f"{files[p][1]}  {files[p][0]}  {'x' if files[p][2] else '-'}  {p}\n" for p in sorted(files, key=lambda p: p.encode("utf-16-be"))
    )
    return hashlib.sha256(lines.encode("utf-8")).hexdigest(), files


# ---- orchestration ---------------------------------------------------------------------------------------------


def object_metadata_url(source):
    return f"https://storage.googleapis.com/storage/v1/b/{source['bucket']}/o/{urllib.parse.quote(source['object'], safe='')}"


def verify_remote_metadata(fetcher, identity, record):
    expected_browser, source = identity["browser"], identity["source"]
    document = fetcher.get_json(source["metadataUrl"])
    if document.get("version") != expected_browser["version"]:
        raise Mismatch(f"metadata version {document.get('version')!r}")
    if str(document.get("revision")) != expected_browser["chromiumSourceRevision"]:
        raise Mismatch(f"metadata Chromium source revision {document.get('revision')!r}")
    urls = [d.get("url") for d in document.get("downloads", {}).get("chrome", []) if d.get("platform") == expected_browser["platform"]]
    if urls != [source["archiveUrl"]]:
        raise Mismatch("the metadata does not name exactly the approved archive URL")
    meta = fetcher.get_json(object_metadata_url(source))
    for field, expected in (
        ("bucket", source["bucket"]),
        ("name", source["object"]),
        ("generation", source["generation"]),
        ("metageneration", source["metageneration"]),
        ("size", str(identity["archive"]["bytes"])),
        ("md5Hash", source["md5Base64"]),
    ):
        if meta.get(field) != expected:
            raise Mismatch(f"object {field} is {meta.get(field)!r}, expected {expected!r}")
    if source.get("crc32cBase64") and meta.get("crc32c") != source["crc32cBase64"]:
        raise Mismatch("object crc32c differs")
    record["object"] = {k: meta.get(k) for k in ("bucket", "name", "generation", "metageneration", "size", "md5Hash", "crc32c", "contentType")}


def acquire(identity, work, fetcher=None, archive=None):
    """Returns the evidence record. Raises Mismatch on any difference. Never executes anything it extracts."""
    record = {
        "schema": 1,
        "browserExecuted": False,
        "runtimeAuthorization": "none",
        "expected": {"version": identity["browser"]["version"], "platform": identity["browser"]["platform"]},
        "retrievedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runner": {
            key: os.environ.get(key, "")
            for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "GITHUB_WORKFLOW", "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")
        }
        | {"machine": platform.machine(), "system": platform.system()},
        "status": "incomplete",
    }
    source = identity["source"]
    os.makedirs(work, mode=0o700, exist_ok=True)
    if os.listdir(work):
        raise Mismatch("the work directory is not empty")
    if archive is None:
        verify_remote_metadata(fetcher, identity, record)
        # The exact generation, not the mutable object URL: an overwritten object cannot be mistaken for the approved one.
        url = f"{source['archiveUrl']}?generation={source['generation']}"
        part = os.path.join(work, "archive.zip.part")
        headers, sha, md5, size, effective = fetcher.download(url, part)
        record["download"] = {
            "requestedUrl": url,
            "effectiveUrl": effective,
            "generationHeader": headers.get("x-goog-generation"),
            "storedLength": headers.get("x-goog-stored-content-length"),
        }
        if effective != url:
            raise Mismatch("the download was redirected")
        if headers.get("x-goog-generation") != source["generation"]:
            raise Mismatch(f"downloaded generation {headers.get('x-goog-generation')!r}")
        header_md5 = [v.split("=", 1)[1] for v in headers.get("x-goog-hash", "").split(",") if v.strip().startswith("md5=")]
        if header_md5 and header_md5[0] != source["md5Base64"]:
            raise Mismatch("the transfer MD5 header differs")
        path = os.path.join(work, "archive.zip")
        os.replace(part, path)
    else:
        path = archive
        sha, md5, size = hash_file(path)
        record["download"] = {"offline": True}
    record["archive"] = {"bytes": size, "sha256": sha, "md5Base64": md5}
    if size != identity["archive"]["bytes"]:
        raise Mismatch(f"archive is {size} bytes, approved {identity['archive']['bytes']}")
    if md5 != source["md5Base64"]:
        raise Mismatch("archive MD5 differs from the object metadata")
    if sha != identity["archive"]["sha256"]:
        raise Mismatch("archive SHA-256 differs from the approved digest")
    # Only now, with the archive identity established, is the archive opened.
    entries = inspect_archive(path, identity)
    destination = os.path.join(work, "tree")
    try:
        extract_archive(path, entries, destination)
        digest, files = tree_digest(destination)
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)  # a failed extraction leaves nothing behind
        raise
    tree = identity["tree"]
    total = sum(item[0] for item in files.values())
    record["tree"] = {"files": len(files), "bytes": total, "digest": digest, "executableFiles": sum(1 for item in files.values() if item[2])}
    if len(files) != tree["files"] or total != tree["bytes"]:
        raise Mismatch(f"extracted {len(files)} files and {total} bytes, not the approved inventory")
    if digest != tree["digest"]:
        raise Mismatch("extracted tree digest differs from the approved digest")
    if not files.get(tree["executable"], (0, "", False))[2]:
        raise Mismatch("the approved executable is not an executable file of the tree")
    record["status"] = "match"
    return record


def validate_evidence(record):
    """Evidence is usable only when it states a complete, matching, non-executing acquisition."""
    failures = []
    if record.get("status") != "match":
        failures.append("status is not match")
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
    if record.get("error"):
        lines.append(f"- failure: {record['error']}")
    lines.append("- Same-object download corroboration only; no publisher signature and no source-to-build provenance is established.")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--identity", required=True)
    parser.add_argument("--work", required=True, help="an empty or new directory (private)")
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--archive", help="verify a local archive instead of downloading (tests only)")
    args = parser.parse_args(argv)
    record = {"status": "incomplete", "browserExecuted": False, "runtimeAuthorization": "none"}
    code = 1
    try:
        identity = load_identity(args.identity)
        record = acquire(identity, args.work, Fetcher() if args.archive is None else None, args.archive)
        failures = validate_evidence(record)
        if failures:
            raise Mismatch("; ".join(failures))
        code = 0
    except Mismatch as error:
        record["status"] = "mismatch"
        record["error"] = str(error)
    except Exception as error:  # a verification that could not finish is a failed verification
        record["status"] = "error"
        record["error"] = f"{type(error).__name__}: {str(error)[:200]}"
    with open(args.evidence, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=1)
        handle.write("\n")
    print("\n".join(summary_lines(record)))
    return code


if __name__ == "__main__":
    sys.exit(main())
