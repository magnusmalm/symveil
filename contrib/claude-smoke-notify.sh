#!/bin/sh
# Run scripts/claude-smoke.sh and append one pass/fail line locally.
# On failure, ask the desktop for a notification. Does not record the reply
# or any token. Not used by CI.
set -eu

script_dir=$(unset CDPATH; cd -- "$(dirname -- "$0")" && pwd) || exit 1
repo=$(cd -- "${script_dir}/.." && pwd) || exit 1

state_dir=${XDG_STATE_HOME:-${HOME:?}/.local/state}/symveil
mkdir -p "$state_dir"
chmod 700 "$state_dir"
log=${state_dir}/claude-smoke.log
touch "$log"
chmod 600 "$log"
stamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# A user unit starts in the home directory, which may be a git checkout.
# The smoke refuses that and only runs inside the temp dir it creates.
cd "${TMPDIR:-/tmp}" || exit 1

if "${repo}/scripts/claude-smoke.sh" >/dev/null 2>&1; then
  printf '%s pass\n' "$stamp" >> "$log"
else
  status=$?
  printf '%s fail exit=%s\n' "$stamp" "$status" >> "$log"
  if command -v notify-send >/dev/null 2>&1; then
    notify-send "SymVeil claude smoke failed" "exit ${status}. See ${log}" || true
  fi
  exit "$status"
fi
