#!/usr/bin/env bash
# Sourced by maintenance scripts. Only file paths, never credentials, enter the
# shell or curl command line. The caller must arrange hd_auth_cleanup on exit.
HD_AUTH_TEMP_DIR=""
HD_AUTH_COOKIE=""
HD_AUTH_REQUIRED=""

hd_auth_cleanup() {
  if [ -n "$HD_AUTH_TEMP_DIR" ]; then
    python3 - "$HD_AUTH_TEMP_DIR" <<'PY'
from pathlib import Path
import shutil, sys
path = Path(sys.argv[1])
if path.name.startswith('huntdeck-auth.'):
    shutil.rmtree(path, ignore_errors=True)
PY
    HD_AUTH_TEMP_DIR=""
  fi
}

hd_auth_prepare() {
  local base="$1" supplied="${2:-}" verify="${3:-}" here
  here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null && pwd)
  if [ -n "$supplied" ]; then
    HD_AUTH_COOKIE="$supplied"
    python3 "$here/auth_helper.py" --url "$base" --cookie-file "$HD_AUTH_COOKIE" ${verify:+--verify} || return 1
  else
    HD_AUTH_TEMP_DIR=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/huntdeck-auth.XXXXXX") || return 1
    HD_AUTH_COOKIE="$HD_AUTH_TEMP_DIR/session.cookies"
    python3 "$here/auth_helper.py" --url "$base" --out "$HD_AUTH_COOKIE" ${verify:+--verify} || { hd_auth_cleanup; return 1; }
  fi
  if grep -q '^# HuntDeck-Auth-Required: yes$' "$HD_AUTH_COOKIE"; then
    HD_AUTH_REQUIRED="yes"
  else
    HD_AUTH_REQUIRED="no"
  fi
}
