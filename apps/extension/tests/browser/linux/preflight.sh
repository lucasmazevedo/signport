#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# PROPOSAL ONLY. Not run by any workflow and not authorized to run. It is the fail-closed isolation preflight for
# the future runtime job (plan P3, P3-Q10): it must be run AS the dedicated execution user INSIDE the network
# namespace, before any browser starts, and it never starts a browser. Any failed check exits non-zero.
set -euo pipefail
fail() { echo "preflight: $1" >&2; exit 1; }

# Identity: not root, not the runner user, no privileged groups, no passwordless sudo.
[ "$(id -u)" -ne 0 ] || fail "running as root"
[ "$(id -un)" = "${SIGNPORT_EXEC_USER:?}" ] || fail "not the dedicated execution user"
for group in sudo adm docker lxd root; do
  id -nG | tr ' ' '\n' | grep -qx "$group" && fail "member of privileged group $group"
done
sudo -n true 2>/dev/null && fail "passwordless sudo works"
[ ! -r /var/run/docker.sock ] || fail "docker socket is readable"

# Credentials: nothing the runner or Actions injects may be visible, and no token-bearing file may be readable.
for name in GITHUB_TOKEN ACTIONS_RUNTIME_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_CACHE_URL ACTIONS_RUNTIME_URL SSH_AUTH_SOCK; do
  [ -z "${!name:-}" ] || fail "environment variable $name is set"
done
for path in "$HOME/.ssh" "$HOME/.git-credentials" "$HOME/.config/gh" "$HOME/.aws" "$HOME/.azure" /home/runner/.ssh /home/runner/.config/gh /home/runner/.docker/config.json; do
  [ ! -r "$path" ] || fail "readable credential path $path"
done
[ -z "$(git config --get-all credential.helper 2>/dev/null || true)" ] || fail "a git credential helper is configured"
[ "$HOME" != "/home/runner" ] || fail "the home directory is the runner home"
for fd in /proc/self/fd/*; do
  n="${fd##*/}"; [ "$n" -le 2 ] || [ "$n" -eq 255 ] || fail "inherited file descriptor $n"
done 2>/dev/null || true

# Network: only loopback, no default route, and real outbound attempts fail by address (no DNS dependence).
mapfile -t links < <(ls /sys/class/net)
[ "${#links[@]}" -eq 1 ] && [ "${links[0]}" = "lo" ] || fail "interfaces other than lo exist: ${links[*]}"
[ -z "$(ip -4 route show default 2>/dev/null)" ] && [ -z "$(ip -6 route show default 2>/dev/null)" ] || fail "a default route exists"
for target in 1.1.1.1:443 8.8.8.8:53 169.254.169.254:80; do
  timeout 3 bash -c "exec 3<>/dev/tcp/${target%:*}/${target#*:}" 2>/dev/null && fail "outbound connection to $target succeeded"
done
[ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net)" ] && fail "same network namespace as init"
if [ "$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo 1)" = 0 ]; then fail "user namespaces disabled"; fi

# Browser tree: read-only for this user.
tree="${SIGNPORT_BROWSER_TREE:?}"
[ ! -w "$tree/chrome-linux64/chrome" ] || fail "the browser tree is writable"
[ ! -u "$tree/chrome-linux64/chrome_sandbox" ] || fail "setuid helper present"
echo "preflight: ok"
