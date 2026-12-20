# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Sourced by dev.sh and pg18.sh. Loads the per-worktree settings of `.signport-dev.env` (untracked, at the repository
# root) so that several worktrees can run side by side without sharing a database, mail box, port or Valet site.
# Only the names below are read, each line is KEY=VALUE, and a variable already set in the environment wins.
# The file holds no secret: passwords live in the PostgreSQL home (`pw`) and in apps/hub/.env.
_profile="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/.signport-dev.env"
if [[ -f "$_profile" ]]; then
  while IFS='=' read -r _k _v; do
    case "$_k" in
      SIGNPORT_DEV_HOME) [[ "$_v" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "profile: invalid $_k" >&2; exit 1; } ;;
      SIGNPORT_DEV_SITE) [[ "$_v" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || { echo "profile: invalid $_k" >&2; exit 1; } ;;
      SIGNPORT_DEV_PG_PORT|SIGNPORT_DEV_MAIL_SMTP_PORT|SIGNPORT_DEV_MAIL_UI_PORT|SIGNPORT_VITE_PORT)
        [[ "$_v" =~ ^[0-9]{4,5}$ ]] || { echo "profile: invalid $_k" >&2; exit 1; } ;;
      *) continue ;;
    esac
    [[ -n "${!_k:-}" ]] || export "$_k=$_v"
  done <"$_profile"
fi
unset _profile _k _v
