#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# The images of HEAD, before anybody uses them: no secret inside, and every known vulnerability shown. Fails when a
# critical one has a fix. Nothing is suppressed; DIR keeps the scanner's own reports.
#   check-images.sh DIR
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?directory of the reports}; mkdir -p "$out/scan"
. "$here/bases.env"
sha=$(git -C "$here" rev-parse HEAD)
for name in hub web engine; do
  docker history --no-trunc --format '{{.CreatedBy}}' "signport-$name:$sha" > "$out/history.txt"
  if grep -iE 'token=|password=|secret=|BEGIN [A-Z ]*PRIVATE KEY' "$out/history.txt"; then exit 1; fi
  found=$(docker run --rm --network none --user 0 --entrypoint sh "signport-$name:$sha" -c \
    'find / -xdev \( -path /proc -o -path /sys -o -path /etc/ssl -o -path "*/vendor" -o -path "*/site-packages" \) -prune -o \( -name .env -o -name "*.key" -o -name "*.pfx" -o -name "*.p12" \) -print')
  [[ -z $found ]] || { echo "$name: $found"; exit 1; }
  docker save "signport-$name:$sha" -o "$out/scan/$name.tar"
done
# One program and nothing else: no shell to look around with, so its files are listed from outside.
box=$(docker create "signport-mail:$sha"); files=$(docker export "$box" | tar -tf - | grep -v '/$' | grep -vE '^(\.dockerenv|dev/console|etc/(hostname|hosts|resolv\.conf|mtab))$'); docker rm "$box" > /dev/null
[[ $files == mailpit ]] || { echo "mail: $files"; exit 1; }
docker save "signport-mail:$sha" -o "$out/scan/mail.tar"
# Not sent to the server, but it made what is: npm must be gone from it. A container that does not run stops here too.
found=$(docker run --rm --network none --entrypoint sh "signport-toolchain:$sha" -c \
  'command -v node > /dev/null || exit 1; for t in npm npx yarn yarnpkg; do command -v "$t" || true; done; ls -d /usr/local/lib/node_modules/npm /opt/yarn-* 2> /dev/null || true')
[[ -z $found ]] || { echo "toolchain: $found"; exit 1; }
docker save "signport-toolchain:$sha" -o "$out/scan/toolchain.tar"
# The one that is used as published: the same one the composition ran.
docker save "$POSTGRES_IMAGE" -o "$out/scan/postgres.tar"
chmod -R a+rX "$out/scan"
for name in hub web engine postgres mail toolchain; do
  docker run --rm -v "$out/scan:/scan:ro" "$GRYPE_IMAGE" "docker-archive:/scan/$name.tar" -o json -q > "$out/$name.json"
  jq -e '.source.type == "image" and (.matches | type == "array")' "$out/$name.json" > /dev/null
done
rm -r "$out/scan"
# One line per finding and package source: severity, whether there is a fix, id, packages, version, fix.
rows='[.matches[] | {s: .vulnerability.severity, f: .vulnerability.fix.state, i: .vulnerability.id, n: .artifact.name, v: .artifact.version, x: (.vulnerability.fix.versions // [] | join(" ")), p: .artifact.locations[0].path}]
  | group_by([.s, .f, .i, .v])[] | [.[0].s, .[0].f, .[0].i, ([.[].n] | unique | join(",")), .[0].v, .[0].x, .[0].p] | @tsv'
for name in hub web engine postgres mail toolchain; do
  # On its own: a report that jq cannot read stops here, and is never taken for one without findings.
  jq -r "$rows" "$out/$name.json" > "$out/$name.tsv"
  echo "== $name"; grep -E '^(Critical|High|Medium)' "$out/$name.tsv" || true
done | tee "$out/findings.txt"
# What is really installed, and what the scanner does not see: libraries compiled into a Python or PHP package. They read
# the documents and speak to the network, so their versions are compared by hand (docs of the homologation).
echo '== versions of what reads documents, XML and the network'
in_image() { docker run --rm --network none --user 0 --entrypoint "$2" "signport-$1:$sha" "${@:3}"; }
in_image hub php -r 'printf("hub: PHP %s, OpenSSL %s, libxml2 %s, libcurl %s, ICU %s\n", PHP_VERSION, OPENSSL_VERSION_TEXT, LIBXML_DOTTED_VERSION, curl_version()["version"], INTL_ICU_VERSION); echo "hub: modules ", implode(" ", get_loaded_extensions()), "\n";'
in_image engine /venv/bin/python -c 'import ssl, sqlite3, zlib, importlib.metadata as m
from lxml import etree
from cryptography.hazmat.backends.openssl.backend import backend
print("engine: OpenSSL", ssl.OPENSSL_VERSION, "| SQLite", sqlite3.sqlite_version, "| zlib", zlib.ZLIB_RUNTIME_VERSION)
print("engine, inside packages: libxml2", ".".join(map(str, etree.LIBXML_VERSION)), "(lxml) |", backend.openssl_version_text(), "(cryptography)")
print("engine:", " ".join(sorted(d.name + "=" + d.version for d in m.distributions())))'
in_image web nginx -V 2>&1 | grep -E '^nginx|^built with' | sed 's/^/web: /'
for name in hub web engine postgres mail toolchain; do
  jq -r '[.matches[] | select(.vulnerability.severity | IN("Critical", "High", "Medium")) | {i: .vulnerability.id, s: .vulnerability.severity}] | unique | group_by(.s)[] | "\(.[0].s) \(length)"' "$out/$name.json" | tr '\n' ' ' | sed "s/^/unique in $name: /"; echo
done
if grep -P '^High\tfixed' "$out/findings.txt" > /dev/null; then echo '::warning::high vulnerabilities with a fix available: see the list above'; fi
if grep -P '^Critical\tfixed' "$out/findings.txt"; then echo 'critical vulnerabilities with a fix available'; exit 1; fi
