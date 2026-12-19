#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Daily start of the SignPort Hub for development on macOS: isolated PostgreSQL 18, Mailpit, the asset watcher and the
# outbox worker, served by Laravel Valet at https://app.signport.test and https://console.signport.test.
#
#   tools/dev/dev.sh up          start everything and stay in the foreground; Ctrl-C stops what this run started
#   tools/dev/dev.sh up --hmr    the same, with the Vite dev server (hot reload) instead of a build watcher
#   tools/dev/dev.sh down        stop a running `up` (watcher and worker), then PostgreSQL and Mailpit started by this script
#   tools/dev/dev.sh status      what is running
#   tools/dev/dev.sh account EMAIL [NAME]   create a verified development account (the password is prompted)
#
# First time: docs/development-macos.md. Development only; nothing here is meant for a server.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
hub="$repo/apps/hub"
home_dir="${SIGNPORT_DEV_HOME:-$HOME/.local/share/signport-dev}"
mkdir -p "$home_dir"
pids=()
up_pid="$home_dir/up.pid"

die() { echo "dev: $*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }

cleanup() {
  trap - INT TERM EXIT
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  for pid in ${pids[@]+"${pids[@]}"}; do wait "$pid" 2>/dev/null || true; done
  rm -f "$up_pid"
}

check_env() {
  [[ -f "$hub/.env" ]] || die "apps/hub/.env is missing; follow docs/development-macos.md (step 4)"
  grep -q '^SIGNPORT_OPERATING_MODE=development' "$hub/.env" || die "SIGNPORT_OPERATING_MODE must be development in apps/hub/.env"
  [[ -d "$hub/vendor" ]] || die "PHP dependencies are missing; see docs/development-macos.md (step 3)"
  [[ -d "$hub/node_modules" ]] || die "frontend dependencies are missing; run: cd apps/hub && pnpm install --frozen-lockfile"
}

start_mailpit() {
  if ! command -v mailpit >/dev/null; then echo "mailpit not installed (brew install mailpit); mail will not be captured"; return 0; fi
  if curl -fs -o /dev/null http://127.0.0.1:8025/; then echo "mailpit already running (http://127.0.0.1:8025)"; return 0; fi
  nohup mailpit --smtp 127.0.0.1:1025 --listen 127.0.0.1:8025 --database "$home_dir/mailpit.db" >"$home_dir/mailpit.log" 2>&1 &
  echo $! >"$home_dir/mailpit.pid"
  disown
  echo "mailpit started (http://127.0.0.1:8025)"
}

# The pid of a running `up`, only while that pid still is this script (a stale file never names another program).
running_up() {
  local pid
  [[ -f "$up_pid" ]] || return 1
  pid=$(cat "$up_pid")
  [[ "$pid" =~ ^[0-9]+$ ]] && ps -o command= -p "$pid" 2>/dev/null | grep -q 'dev\.sh up' || return 1
  echo "$pid"
}

stop_up() {
  local pid
  pid=$(running_up) || return 0
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.2; done
  die "the running 'up' (pid $pid) did not stop"
}

stop_mailpit() {
  if [[ -f "$home_dir/mailpit.pid" ]]; then
    kill "$(cat "$home_dir/mailpit.pid")" 2>/dev/null || true
    rm -f "$home_dir/mailpit.pid"
  fi
}

up() {
  check_env
  local other
  if other=$(running_up); then die "'up' is already running (pid $other); use 'down' first"; fi
  say "PostgreSQL 18"
  "$here/pg18.sh" start
  say "Mailpit"
  start_mailpit
  say "Migrations"
  (cd "$hub" && php artisan migrate --force)
  say "Valet"
  if command -v valet >/dev/null; then valet links 2>/dev/null | grep -E 'signport' || echo "no Valet link for signport: run 'valet link signport' inside apps/hub, then 'valet secure signport'"; fi
  trap cleanup INT TERM EXIT
  echo $$ >"$up_pid"
  say "Assets and outbox worker (Ctrl-C stops them)"
  if [[ "${1:-}" == "--hmr" ]]; then
    (cd "$hub" && exec pnpm exec vite) & pids+=($!)
  else
    (cd "$hub" && exec pnpm exec vite build --watch) & pids+=($!)
  fi
  (cd "$hub" && exec php artisan signport:outbox:work) & pids+=($!)
  cat <<'EOF'

  App      https://app.signport.test
  Console  https://console.signport.test
  Mail     http://127.0.0.1:8025

EOF
  # Wait for the two processes this run started (not for Mailpit, which keeps running until `down`).
  wait "${pids[@]}" || true
}

down() {
  stop_up
  stop_mailpit
  "$here/pg18.sh" stop
}

status() {
  "$here/pg18.sh" status || true
  if curl -fs -o /dev/null http://127.0.0.1:8025/; then echo "mailpit: running"; else echo "mailpit: stopped"; fi
  for host in app console; do
    printf '%s: ' "$host"
    curl -s -o /dev/null -w '%{http_code}\n' --max-time 5 "https://$host.signport.test/entrar" || echo unreachable
  done
}

case "${1:-}" in
  up) shift; up "$@" ;;
  down) down ;;
  status) status ;;
  account) shift; [[ $# -ge 1 ]] || die "usage: dev.sh account EMAIL [NAME]"; cd "$hub" && php artisan signport:account:create "$1" ${2:+--name="$2"} ;;
  *) die "usage: dev.sh up [--hmr] | down | status | account EMAIL [NAME]" ;;
esac
