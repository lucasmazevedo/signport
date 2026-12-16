# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Trusted staging of the browser campaign inputs (plan P3, D1). Run as root, by a workflow step, AFTER the dependencies were
installed and the artifacts were built as the unprivileged runner user and BEFORE anything enters the restricted runtime.
Copies into the root-owned staging tree, never links back to the workspace:

* node/bin/node        the verified Node.js executable (one file);
* repo/                the harness subset in its REPOSITORY-RELATIVE layout (the harness reads the protocol fixtures and the Desktop golden
                       responses relative to its own location): apps/extension/{package.json, scripts, tests/browser, tests/host,
                       tests/generated, .output, node_modules with its pnpm layout and its INTERNAL relative links},
                       packages/protocol/fixtures and apps/desktop/tests/golden/responses.jsonl;
* browser/             the verified Chrome for Testing tree, with its modes preserved, except the one reviewed transformation:
                       0600 -> 0644 of exactly chrome-linux64/deb.deps and chrome-linux64/rpm.deps (the harness hashes the
                       whole tree as the runtime user). Executable bits and bytes are untouched; chrome_sandbox is NOT setuid.

Everything is owned by root and not group or world writable. Nothing is read from a home directory or from the environment.
The report (JSON on stdout) lists the mode transformation and the digests so the supervisor can verify them independently.
"""
import argparse
import json
import os
import shutil
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import browser_runtime_prep as rp  # noqa: E402

Refusal = rp.Refusal
EXT_ITEMS = tuple(f"apps/extension/{item}" for item in ("package.json", "scripts", "node_modules", ".output", "tests/browser", "tests/host", "tests/generated"))
REPO_ITEMS = ("packages/protocol/fixtures", "apps/desktop/tests/golden/responses.jsonl")
ITEMS = (*EXT_ITEMS, *REPO_ITEMS)


def _ensure_dir(path, mode=0o755, owner=(0, 0), lchown=os.lchown):
    os.makedirs(path, exist_ok=True)
    os.chmod(path, mode)
    lchown(path, *owner)


def normalize(root, owner=(0, 0), lchown=os.lchown, walk=os.walk):
    """Root ownership for every entry, directories 0755, files 0755 if any execute bit else 0644. Links keep their target;
    only their owner changes. Returns the number of entries."""
    count = 0
    for current, dirs, files in walk(root, followlinks=False):
        for name in [*dirs, *files]:
            path = os.path.join(current, name)
            st = os.lstat(path)
            lchown(path, *owner)
            count += 1
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                os.chmod(path, 0o755)
            elif stat.S_ISREG(st.st_mode):
                os.chmod(path, 0o755 if st.st_mode & 0o111 else 0o644)
            else:
                raise Refusal(f"{path}: not a regular file, directory or link")
    lchown(root, *owner)
    os.chmod(root, 0o755)
    return count


def copy_repository(source, destination, owner=(0, 0), lchown=os.lchown):
    """The harness subset in its repository-relative layout. Absolute links are refused by the staging policy afterwards; a
    link is copied as a link."""
    for item in ITEMS:
        src, dst = os.path.join(source, item), os.path.join(destination, item)
        if not os.path.lexists(src):
            raise Refusal(f"the extension subset lacks {item}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.isdir(src) and not os.path.islink(src):
            shutil.copytree(src, dst, symlinks=True)
        else:
            shutil.copy2(src, dst, follow_symlinks=False)
    return normalize(destination, owner, lchown)


def stage_browser(source, destination, owner=(0, 0), lchown=os.lchown):
    """Copy the verified tree exactly (modes included), refuse anything that is not a regular file or directory, apply the
    one reviewed transformation and report original and staged mode of the changed files."""
    modes = {}
    for current, dirs, files in os.walk(source, followlinks=False):
        for name in [*dirs, *files]:
            path = os.path.join(current, name)
            st = os.lstat(path)
            if stat.S_ISDIR(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                raise Refusal(f"{os.path.relpath(path, source)}: not a regular file")
            modes[os.path.relpath(path, source).replace(os.sep, "/")] = st.st_mode
    plan = rp.plan_staging_modes(modes)  # refuses setuid/setgid/sticky and any other non-world-readable file
    shutil.copytree(source, destination, symlinks=False, copy_function=shutil.copy2)
    for path, _before, after in plan:
        os.chmod(os.path.join(destination, path), after)
    for current, dirs, files in os.walk(destination, followlinks=False):
        for name in dirs:
            os.chmod(os.path.join(current, name), 0o755)
            lchown(os.path.join(current, name), *owner)
        for name in files:
            lchown(os.path.join(current, name), *owner)
    lchown(destination, *owner)
    os.chmod(destination, 0o755)
    return [{"path": path, "original": oct(before), "staged": oct(after)} for path, before, after in plan]


def stage_node(source_binary, destination_dir, owner=(0, 0), lchown=os.lchown):
    os.makedirs(os.path.join(destination_dir, "bin"), exist_ok=True)
    target = os.path.join(destination_dir, "bin", "node")
    shutil.copy2(source_binary, target, follow_symlinks=True)
    for path in (destination_dir, os.path.join(destination_dir, "bin")):
        os.chmod(path, 0o755)
        lchown(path, *owner)
    os.chmod(target, 0o755)
    lchown(target, *owner)
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("repository", "node", "browser", "staging"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("refused: staging runs as root", file=sys.stderr)
        return 1
    staging = args.staging
    if staging != rp.STAGING_ROOT or not os.path.isfile(os.path.join(staging, ".campaign-owned")):
        print("refused: not the campaign staging tree", file=sys.stderr)
        return 1
    for sub in ("repo", "node", "browser", "apparmor"):
        if os.path.lexists(os.path.join(staging, sub)):
            print(f"refused: {sub} is already staged", file=sys.stderr)
            return 1
    report = {}
    try:
        report["repositoryEntries"] = copy_repository(args.repository, os.path.join(staging, "repo"))
        report["node"] = stage_node(args.node, os.path.join(staging, "node"))
        report["browserModeTransformations"] = stage_browser(args.browser, os.path.join(staging, "browser"))
        _ensure_dir(os.path.join(staging, "apparmor"))
    except (Refusal, OSError) as error:
        print(f"refused: {type(error).__name__}: {str(error)[:300]}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
