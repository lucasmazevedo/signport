#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Walks the public API of a development Hub with synthetic data: upload, version, signing request, query, repeat, new
# link, cancellation and, when a second application's credential is given, its refusal. Credentials are typed at silent
# prompts and sent through curl's standard input: they are never arguments, never exported and never printed, and
# neither are the signing links. Needs curl and python3.
#
# usage: tools/dev/demo-api.sh https://api.signport.test   (credentials: the four scopes, sandbox)
#        SIGNPORT_CACERT=/path/rootCA.pem for a local certificate authority curl does not know.
set -euo pipefail
set +x

origin=${1:?usage: demo-api.sh <api origin>}
api="${origin%/}/api/v1"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

printf 'Credential of application A (input hidden): ' >&2
read -rs token; echo >&2
printf 'Credential of another application B (input hidden, Enter to skip): ' >&2
read -rs other; echo >&2

tls=()
[ -z "${SIGNPORT_CACERT:-}" ] || tls=(--cacert "$SIGNPORT_CACERT")

# call <credential> <expected status> <curl arguments...>; the body is left in $work/body.
call() {
  local credential=$1 expected=$2 status
  shift 2
  # -q first: no ~/.curlrc, which could trace the header. A pipe, not a here-string, which may be a temporary file.
  status=$(printf 'Authorization: Bearer %s\n' "$credential" | curl -q -sS ${tls[@]+"${tls[@]}"} -o "$work/body" -w '%{http_code}' -H @- "$@")
  if [ "$status" != "$expected" ]; then
    printf 'FAILED: expected %s, got %s: ' "$expected" "$status" >&2
    field code >&2 || true
    exit 1
  fi
}
# field <dotted name> of the last answer
field() { python3 -I -c 'import json,sys
value = json.load(open(sys.argv[1]))
for part in sys.argv[2].split("."):
    value = value[part]
print(value)' "$work/body" "$1"; }
step() { printf '\n== %s\n' "$1"; }
key() { python3 -I -c 'import uuid; print(uuid.uuid4().hex)'; }

printf '%%PDF-1.7\n%% SignPort synthetic demonstration %s\n%%%%EOF\n' "$(key)" >"$work/demo.pdf"

step 'Who am I'
call "$token" 200 "$api/application"
echo "application: $(field application_name) (environment $(field environment))"

step 'Upload a synthetic PDF'
document_key=$(key)
upload=(-H "Idempotency-Key: $document_key" -H 'Content-Type: application/pdf' -H 'X-File-Name: demo.pdf' --data-binary "@$work/demo.pdf" "$api/documents")
call "$token" 201 "${upload[@]}"
document=$(field id)
version=$(field latest_version.id)
echo "document $document, version 1 $version, sha256 $(field latest_version.sha256)"
call "$token" 200 "${upload[@]}"
echo 'same key, same content: 200, nothing new'

step 'Add a version'
printf '%%PDF-1.7\n%% second synthetic version\n%%%%EOF\n' >"$work/v2.pdf"
call "$token" 201 -H "Idempotency-Key: $(key)" -H 'Content-Type: application/pdf' --data-binary "@$work/v2.pdf" "$api/documents/$document/versions"
echo "version $(field number) $(field id); the request below still names version 1"

step 'Create a signing request'
request_key=$(key)
body="{\"document_version_id\":\"$version\",\"signer_email\":\"assinante@example.test\",\"purpose_code\":\"document_signature\",\"policy\":\"icpbr-pades-rb\",\"external_reference\":\"demo:$request_key\"}"
create=(-H "Idempotency-Key: $request_key" -H 'Content-Type: application/json' -d "$body" "$api/signing-requests")
call "$token" 201 "${create[@]}"
request=$(field id)
echo "request $request is $(field status); signing link received (not printed)"
call "$token" 200 "${create[@]}"
echo "repeat: 200, replayed=$(field replayed), no link"
call "$token" 409 -H "Idempotency-Key: $request_key" -H 'Content-Type: application/json' -d "${body/demo:/outro:}" "$api/signing-requests"
echo "same key, other content: 409 $(field code)"

step 'Query and issue a new link'
call "$token" 200 "$api/signing-requests/$request"
echo "status $(field status), expires $(field expires_at)"
call "$token" 201 -X POST "$api/signing-requests/$request/signing-url"
echo "new link issued at $(field issued_at); the previous one no longer works"

if [ -n "$other" ]; then
  step 'Another application'
  call "$other" 404 "$api/documents/$document"
  call "$other" 404 "$api/signing-requests/$request"
  call "$other" 404 -X POST "$api/signing-requests/$request/cancel"
  echo 'application B: 404 for the document and the request of A'
fi

step 'Cancel'
call "$token" 200 -X POST "$api/signing-requests/$request/cancel"
echo "status $(field status)"
call "$token" 409 -X POST "$api/signing-requests/$request/signing-url"
echo "no new link for a cancelled request: 409 $(field code)"
printf '\nDone. Nothing was signed: hosted signing is a later delivery.\n'
