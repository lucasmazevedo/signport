#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# The issuing key of the synthetic PKI, kept out of the running Engine (ADR-0026, item 3).
#   issuer.sh seal FILE              encrypts it to BACKUP_AGE_RECIPIENT; the original stays until the next step
#   issuer.sh remove < PUBLIC        removes the original, given the public key read from the encrypted copy:
#                                    age -d -i KEY FILE | openssl pkey -pubout
#                                    (from FILE and never from the certificate, or it proves nothing)
#   issuer.sh check                  fails while the Engine's volume still has the key
#   issuer.sh issue CSR CERT < KEY   one synthetic signer certificate, with the decrypted key on standard input only
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export SIGNPORT_ETC=${SIGNPORT_ETC:-/etc/signport}
set -a; . "$here/bases.env"; [[ ! -r $SIGNPORT_ETC/release.env ]] || . "$SIGNPORT_ETC/release.env"; set +a
# Not a service of the composition: no network, and nothing it prints is recorded by Docker.
box() {   # MODE command...
  docker run --rm -i --network none --log-driver none --cap-drop ALL --security-opt no-new-privileges:true \
    -v "signport-homolog_enginestate:/state:$1" "signport-engine:${IMAGE_TAG:?}" "${@:2}"
}
umask 077
case ${1:-} in
  seal)
    file=${2:?encrypted file}
    : "${BACKUP_AGE_RECIPIENT:?age public key}"
    [[ ! -e $file ]] || { echo "$file exists; nothing was changed" >&2; exit 1; }
    trap 'rm -f "$file.part"' EXIT
    box ro cat /state/intermediate.key < /dev/null | age -r "$BACKUP_AGE_RECIPIENT" -o "$file.part"
    sync "$file.part"; mv "$file.part" "$file"; sync "$(dirname "$file")"
    ;;
  remove)
    # Whoever has the public key of the copy opened it: only then is the original not needed.
    given=$(openssl pkey -pubin -pubout)
    held=$(box ro cat /state/intermediate.pem < /dev/null | openssl x509 -pubkey -noout)
    [[ -n $given && $given == "$held" ]] || { echo 'that is not the public key of the issuer; nothing was removed' >&2; exit 1; }
    box rw rm -f /state/intermediate.key < /dev/null
    ;;
  check)
    # The certificate proves that the volume was read.
    found=$(box ro sh -c 'cd /state && ls intermediate.pem && find . ! -readable && find . -type f -exec grep -l "PRIVATE KEY" {} +' < /dev/null || true)
    [[ $(LC_ALL=C sort <<< "$found") == $'./tls/localhost.key\nintermediate.pem' ]] || { echo 'the issuing key is still in the volume, or the volume was not read' >&2; exit 1; }
    ;;
  issue)
    csr=$(cat "${2:?request}"); target=${3:?certificate}
    trap 'rm -f "$target.part"' EXIT
    # The key exists only in the memory of this container, for as long as it takes to sign.
    box ro sh -euc '
      work=$(mktemp -d /dev/shm/issuer.XXXXXX); cat > "$work/intermediate.key"
      cp /state/intermediate.pem "$work"; printf "%s\n" "$1" > "$work/request.pem"
      /venv/bin/python /src/tools/lab/lab_pki.py issue --state "$work" --csr "$work/request.pem" --out "$work/signer.cer" >&2
      cat "$work/signer.cer"' sh "$csr" > "$target.part"
    [[ -s $target.part ]]; mv "$target.part" "$target"
    ;;
  *) sed -n '4,10p' "$0" >&2; exit 1 ;;
esac
