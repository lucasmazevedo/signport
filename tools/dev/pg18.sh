#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# An isolated, exclusive PostgreSQL 18 for SignPort development on macOS (Apple silicon). It never touches another
# PostgreSQL (for example the DBngin one), uses its own port and data directory and holds only SignPort databases.
# Development only: the password file is local and the server listens on 127.0.0.1 and one Unix socket.
#
#   tools/dev/pg18.sh setup    download (checked against a pinned SHA-256), initialise, create user and databases
#   tools/dev/pg18.sh start | stop | status
#   tools/dev/pg18.sh psql [database]   open psql (a client from PATH or Homebrew libpq) as the SignPort user
#   tools/dev/pg18.sh env      print the DB_* values for apps/hub/.env
#
# Binaries: the embedded-postgres-binaries jar of io.zonky.test.postgres (Apache-2.0 build of the PostgreSQL
# community release). The SHA-256 below is pinned from the file whose Maven-published SHA-1 matched on 2026-12-19.
set -euo pipefail

HOME_DIR="${SIGNPORT_DEV_HOME:-$HOME/.local/share/signport-dev}"
PORT="${SIGNPORT_DEV_PG_PORT:-5418}"
VERSION=18.7.0
JAR="embedded-postgres-binaries-darwin-arm64v8-$VERSION.jar"
URL="https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-darwin-arm64v8/$VERSION/$JAR"
SHA256=42b3812af4fd991ba3b06378590069b082a5912c77ee35b54b25800fcfc52af1
SHA1=fbd8d39209599eb083f678e14dc6a09122f30d68
ROOT="$HOME_DIR/pg18"
BIN="$ROOT/pg/bin"
DATA="$ROOT/data"
PW="$ROOT/pw"
ROLE=signport_hub

die() { echo "pg18: $*" >&2; exit 1; }

hash256() { shasum -a 256 "$1" | cut -d' ' -f1; }
hash1() { shasum -a 1 "$1" | cut -d' ' -f1; }

setup() {
  [[ "$(uname -s)-$(uname -m)" == Darwin-arm64 ]] || die "this script supports macOS on Apple silicon only; use Docker elsewhere"
  umask 077
  mkdir -p "$ROOT/cache" "$ROOT/pg"
  chmod 700 "$HOME_DIR" "$ROOT"
  if [[ ! -x "$BIN/postgres" ]]; then
    if [[ ! -f "$ROOT/cache/$JAR" ]]; then
      curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "$ROOT/cache/$JAR.part" "$URL"
      mv "$ROOT/cache/$JAR.part" "$ROOT/cache/$JAR"
    fi
    [[ "$(hash256 "$ROOT/cache/$JAR")" == "$SHA256" ]] || die "SHA-256 of $JAR does not match the pin; delete $ROOT/cache and investigate"
    [[ "$(hash1 "$ROOT/cache/$JAR")" == "$SHA1" ]] || die "SHA-1 of $JAR does not match the Maven value"
    work=$(mktemp -d "$ROOT/extract.XXXXXX")
    (cd "$work" && unzip -q "$ROOT/cache/$JAR" postgres-darwin-arm_64.txz && tar -xJf postgres-darwin-arm_64.txz -C "$ROOT/pg")
    rm -rf "$work"
  fi
  [[ "$("$BIN/postgres" --version)" == "postgres (PostgreSQL) 18."* ]] || die "unexpected PostgreSQL version"
  if [[ ! -f "$PW" ]]; then
    head -c 24 /dev/urandom | base64 | tr -d '/+=\n' >"$PW"
    chmod 600 "$PW"
  fi
  if [[ ! -d "$DATA" ]]; then
    "$BIN/initdb" -D "$DATA" -U "$ROLE" --pwfile="$PW" --auth-local=scram-sha-256 --auth-host=scram-sha-256 -E UTF8 --locale=C >/dev/null
    {
      echo "listen_addresses = '127.0.0.1'"
      echo "port = $PORT"
      echo "unix_socket_directories = '$ROOT'"
      echo "unix_socket_permissions = 0700"
      echo "shared_buffers = 128MB"
      echo "fsync = on"
    } >>"$DATA/postgresql.conf"
  fi
  start
  for database in signport_dev signport_test; do
    # The bundle has no client; PHP (a prerequisite of the Hub) creates the databases.
    PGPW="$(cat "$PW")" PGPORT_="$PORT" PGROLE_="$ROLE" DBNAME_="$database" php -r '
      $pdo = new PDO("pgsql:host=127.0.0.1;port=".getenv("PGPORT_").";dbname=postgres", getenv("PGROLE_"), getenv("PGPW"));
      $name = getenv("DBNAME_");
      $exists = $pdo->prepare("select 1 from pg_database where datname = ?");
      $exists->execute([$name]);
      if ($exists->fetchColumn() === false) { $pdo->exec("create database ".preg_replace("/[^a-z_]/", "", $name)); }
    '
  done
  echo "PostgreSQL 18 ready on 127.0.0.1:$PORT (databases signport_dev, signport_test; data in $DATA)"
}

running() { "$BIN/pg_ctl" -D "$DATA" status >/dev/null 2>&1; }

start() {
  [[ -x "$BIN/pg_ctl" && -d "$DATA" ]] || die "not set up; run: tools/dev/pg18.sh setup"
  if running; then return 0; fi
  "$BIN/pg_ctl" -D "$DATA" -l "$ROOT/pg.log" -w start >/dev/null
}

stop() {
  if running; then "$BIN/pg_ctl" -D "$DATA" -m fast -w stop >/dev/null; fi
}

case "${1:-}" in
  setup) setup ;;
  start) start; echo "running on 127.0.0.1:$PORT" ;;
  stop) stop; echo "stopped" ;;
  status) if running; then echo "running on 127.0.0.1:$PORT"; else echo "stopped"; exit 3; fi ;;
  psql)
    shift
    client=$(command -v psql || true)
    [[ -n "$client" ]] || client=$(ls /opt/homebrew/opt/libpq*/bin/psql 2>/dev/null | head -n 1 || true)
    [[ -n "$client" ]] || die "no psql client found (brew install libpq)"
    PGPASSWORD="$(cat "$PW")" exec "$client" -h 127.0.0.1 -p "$PORT" -U "$ROLE" -d "${1:-signport_dev}" ;;
  env) printf 'DB_HOST=127.0.0.1\nDB_PORT=%s\nDB_DATABASE=signport_dev\nDB_USERNAME=%s\nDB_PASSWORD=%s\n' "$PORT" "$ROLE" "$(cat "$PW")" ;;
  *) die "usage: pg18.sh setup|start|stop|status|psql [database]|env" ;;
esac
