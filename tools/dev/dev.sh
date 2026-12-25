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
#   tools/dev/dev.sh init        first run of a worktree: own PostgreSQL, directories and apps/hub/.env (never overwrites)
#
# Side-by-side worktrees: the untracked `.signport-dev.env` at the repository root (see tools/dev/profile.sh) gives each one
# its own Valet site, PostgreSQL home and port, Mailpit ports and Vite port. Without it the defaults below apply.
#
# First time: docs/development-macos.md. Development only; nothing here is meant for a server.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck source=profile.sh
. "$here/profile.sh"
site="${SIGNPORT_DEV_SITE:-signport}"
smtp_port="${SIGNPORT_DEV_MAIL_SMTP_PORT:-1025}"
ui_port="${SIGNPORT_DEV_MAIL_UI_PORT:-8025}"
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
  grep -qE '^SIGNPORT_DEPLOYMENT=(self_hosted|cloud)$' "$hub/.env" || die "set SIGNPORT_DEPLOYMENT=self_hosted in apps/hub/.env, then: php artisan migrate && php artisan signport:installation:record-deployment self_hosted"
  [[ -d "$hub/vendor" ]] || die "PHP dependencies are missing; see docs/development-macos.md (step 3)"
  [[ -d "$hub/node_modules" ]] || die "frontend dependencies are missing; run: cd apps/hub && pnpm install --frozen-lockfile"
}

start_mailpit() {
  if ! command -v mailpit >/dev/null; then echo "mailpit not installed (brew install mailpit); mail will not be captured"; return 0; fi
  if curl -fs -o /dev/null http://127.0.0.1:$ui_port/; then echo "mailpit already running (http://127.0.0.1:$ui_port)"; return 0; fi
  nohup mailpit --smtp 127.0.0.1:$smtp_port --listen 127.0.0.1:$ui_port --database "$home_dir/mailpit.db" >"$home_dir/mailpit.log" 2>&1 &
  echo $! >"$home_dir/mailpit.pid"
  disown
  echo "mailpit started (http://127.0.0.1:$ui_port)"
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
  if command -v valet >/dev/null; then valet links 2>/dev/null | grep -F "| $site " || echo "no Valet link for $site: run 'valet link $site' inside apps/hub, then 'valet secure $site'"; fi
  trap cleanup INT TERM EXIT
  echo $$ >"$up_pid"
  say "Assets and outbox worker (Ctrl-C stops them)"
  if [[ "${1:-}" == "--hmr" ]]; then
    (cd "$hub" && exec pnpm exec vite) & pids+=($!)
  else
    (cd "$hub" && exec pnpm exec vite build --watch) & pids+=($!)
  fi
  (cd "$hub" && exec php artisan signport:outbox:work) & pids+=($!)
  printf '\n  App      https://app.%s.test\n  Console  https://console.%s.test\n  Mail     http://127.0.0.1:%s\n\n' "$site" "$site" "$ui_port"
  # Wait for the two processes this run started (not for Mailpit, which keeps running until `down`).
  wait "${pids[@]}" || true
}

# Sets KEY=value in a dotenv file (replace or append), keeping the mode of the file.
set_env() {
  local file=$1 key=$2 value=$3 tmp
  tmp=$(mktemp "$file.XXXXXX")
  awk -v k="$key" -v v="$value" 'BEGIN{FS=OFS="="} $1==k{print k "=" v; f=1; next} {print} END{if(!f)print k "=" v}' "$file" >"$tmp"
  mv "$tmp" "$file"
}

# Prepares a worktree that has no apps/hub/.env: its own PostgreSQL 18 (home and port from the profile), the key
# directories, a fresh APP_KEY and the origins of its Valet site. It refuses to touch an existing .env.
init() {
  local dir env_dir
  [[ ! -e "$hub/.env" ]] || die "apps/hub/.env already exists; init never overwrites it"
  [[ -f "$hub/.env.example" ]] || die "apps/hub/.env.example is missing"
  [[ -d "$hub/vendor" ]] || die "PHP dependencies are missing; see docs/development-macos.md (step 3)"
  say "PostgreSQL 18 (home $home_dir)"
  "$here/pg18.sh" setup
  umask 077
  for dir in keyring recovery sealing hmac documents signed; do mkdir -p "$home_dir/$dir"; done
  cp "$hub/.env.example" "$hub/.env"
  env_dir="$hub/.env"
  while IFS='=' read -r key value; do set_env "$env_dir" "$key" "$value"; done < <("$here/pg18.sh" env)
  set_env "$env_dir" SIGNPORT_OPERATING_MODE development
  set_env "$env_dir" SIGNPORT_DEPLOYMENT self_hosted
  set_env "$env_dir" SIGNPORT_ISSUER_ORIGIN "https://app.$site.test"
  set_env "$env_dir" SIGNPORT_CONSOLE_ORIGIN "https://console.$site.test"
  set_env "$env_dir" SIGNPORT_API_ORIGIN "https://api.$site.test"
  set_env "$env_dir" SIGNPORT_DISPLAY_NAME '"SignPort (desenvolvimento)"'
  set_env "$env_dir" SIGNPORT_SOURCE_CODE_URL "https://github.com/lucasmazevedo/signport"
  set_env "$env_dir" SIGNPORT_REGISTRATION open
  set_env "$env_dir" SIGNPORT_AUTHZ_KEYRING_DIR "$home_dir/keyring"
  set_env "$env_dir" SIGNPORT_RECOVERY_STATE_DIR "$home_dir/recovery"
  set_env "$env_dir" SIGNPORT_RESPONSE_SEALING_KEYRING_DIR "$home_dir/sealing"
  set_env "$env_dir" SIGNPORT_IDEMPOTENCY_HMAC_KEYRING_DIR "$home_dir/hmac"
  set_env "$env_dir" SIGNPORT_DOCUMENT_STORAGE_DIR "$home_dir/documents"
  set_env "$env_dir" SIGNPORT_SIGNED_STORAGE_DIR "$home_dir/signed"
  set_env "$env_dir" MAIL_PORT "$smtp_port"
  set_env "$env_dir" SESSION_DRIVER signport
  set_env "$env_dir" CACHE_STORE file
  (cd "$hub" && php artisan key:generate --force >/dev/null && php artisan migrate --force && php artisan signport:installation:init)
  cat <<MSG

  apps/hub/.env written for site "$site". Next:
    cd apps/hub && valet link $site && valet isolate php@8.4 --site=$site && valet secure $site
    tools/dev/dev.sh up
MSG
}

down() {
  stop_up
  stop_mailpit
  "$here/pg18.sh" stop
}

status() {
  "$here/pg18.sh" status || true
  if curl -fs -o /dev/null "http://127.0.0.1:$ui_port/"; then echo "mailpit: running (port $ui_port)"; else echo "mailpit: stopped"; fi
  for host in app console; do
    printf '%s: ' "$host"
    curl -s -o /dev/null -w '%{http_code}\n' --max-time 5 "https://$host.$site.test/entrar" || echo unreachable
  done
}

case "${1:-}" in
  up) shift; up "$@" ;;
  down) down ;;
  status) status ;;
  init) init ;;
  account) shift; [[ $# -ge 1 ]] || die "usage: dev.sh account EMAIL [NAME]"; cd "$hub" && php artisan signport:account:create "$1" ${2:+--name="$2"} ;;
  *) die "usage: dev.sh up [--hmr] | down | status | init | account EMAIL [NAME]" ;;
esac
