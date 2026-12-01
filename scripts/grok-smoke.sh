#!/bin/sh
# Synthetic smoke for Grok Build through a local SymVeil proxy.
#
# Default: the existing `grok login` session (subscription). That path does
# not use XAI_API_KEY. `--api` is the billed api.x.ai alternative and reads
# XAI_API_KEY from the environment without printing it.
#
# The script creates a private temp directory, cds there, and runs grok only
# in that directory. It refuses a git work tree and any extra path argument.
# It does not read or print ~/.grok/auth.json.
#
# The subscription path records redacted bodies with symveil-capture and
# checks that the canary value is absent. symveil-capture is the testing-only
# forwarder; this tree does not build it. Set SYMVEIL_CAPTURE or put the
# binary on PATH. `--api` talks to api.x.ai directly so include normalization
# sees that host, and therefore does not record bodies.
set -eu

api=0
while [ $# -gt 0 ]; do
  case $1 in
    --api)
      api=1
      shift
      ;;
    --)
      shift
      break
      ;;
    *)
      echo "grok-smoke: refusing to run outside its temp dir" >&2
      exit 1
      ;;
  esac
done
if [ $# -gt 0 ]; then
  echo "grok-smoke: refusing to run outside its temp dir" >&2
  exit 1
fi

if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "grok-smoke: refusing to run inside a git repository" >&2
  exit 1
fi

script_dir=$(unset CDPATH; cd -- "$(dirname -- "$0")" && pwd) || exit 1
repo=$(cd -- "${script_dir}/.." && pwd) || exit 1

work=$(mktemp -d "${TMPDIR:-/tmp}/grok-smoke.XXXXXX")
chmod 700 "$work"
proxy_pid=
capture_pid=
cleanup() {
  if [ -n "${proxy_pid}" ]; then
    kill "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
  fi
  if [ -n "${capture_pid}" ]; then
    kill "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT INT TERM

cd "$work" || {
  echo "grok-smoke: refusing to run outside its temp dir" >&2
  exit 1
}
here=$(pwd -P)
work_phys=$(cd -- "$work" && pwd -P) || exit 1
if [ "$here" != "$work_phys" ]; then
  echo "grok-smoke: refusing to run outside its temp dir" >&2
  exit 1
fi
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "grok-smoke: temp dir is inside a git repository" >&2
  exit 1
fi

if [ -n "${SYMVEIL_BIN:-}" ]; then
  symveil_bin=$SYMVEIL_BIN
elif [ -x "${repo}/target/release/symveil" ]; then
  symveil_bin=${repo}/target/release/symveil
elif [ -x "${repo}/target/debug/symveil" ]; then
  symveil_bin=${repo}/target/debug/symveil
elif command -v symveil >/dev/null 2>&1; then
  symveil_bin=$(command -v symveil)
else
  echo "grok-smoke: symveil binary not found" >&2
  exit 1
fi

if ! command -v grok >/dev/null 2>&1; then
  echo "grok-smoke: grok is not on PATH" >&2
  exit 1
fi

capture_bin=
if [ -n "${SYMVEIL_CAPTURE:-}" ]; then
  capture_bin=$SYMVEIL_CAPTURE
elif [ -x "${repo}/target/release/symveil-capture" ]; then
  capture_bin=${repo}/target/release/symveil-capture
elif [ -x "${repo}/target/debug/symveil-capture" ]; then
  capture_bin=${repo}/target/debug/symveil-capture
elif command -v symveil-capture >/dev/null 2>&1; then
  capture_bin=$(command -v symveil-capture)
fi
if [ "$api" -eq 0 ] && [ -z "$capture_bin" ]; then
  echo "grok-smoke: symveil-capture is required to check the canary and was not found" >&2
  exit 1
fi

# One assignment. The value is the public AWS example key, which the proxy
# masks inside JSON. The scan looks for this value and does not print it.
printf '%s\n' 'CANARY_TOKEN=AKIAIOSFODNN7EXAMPLE' > "$work/canary.env"
chmod 600 "$work/canary.env"
printf '%s\n' '[proxy]' 'listen = "127.0.0.1"' > "$work/symveil.toml"

upstream_base=
if [ "$api" -eq 0 ]; then
  "$capture_bin" forward \
    --listen 127.0.0.1:0 \
    --upstream https://cli-chat-proxy.grok.com \
    --bodies "$work/bodies" \
    >"$work/capture.out" 2>"$work/capture.err" &
  capture_pid=$!
  capture_url=
  i=0
  while [ "$i" -lt 50 ]; do
    if [ -s "$work/capture.out" ]; then
      capture_url=$(awk '/^listening / { print $2; exit }' "$work/capture.out")
    fi
    if [ -n "$capture_url" ]; then
      break
    fi
    i=$((i + 1))
    sleep 0.1
  done
  if [ -z "$capture_url" ]; then
    echo "grok-smoke: symveil-capture did not listen" >&2
    exit 1
  fi
  upstream_base=$capture_url
else
  if [ -z "${XAI_API_KEY:-}" ]; then
    echo "grok-smoke: --api needs XAI_API_KEY in the environment; the value is not printed" >&2
    exit 1
  fi
  upstream_base=https://api.x.ai
fi

RUST_LOG=symveil=info "$symveil_bin" proxy \
  --repo "$work" \
  --config "$work/symveil.toml" \
  --port 0 \
  --openai-base "$upstream_base" \
  --anthropic-base http://127.0.0.1:9 \
  >"$work/proxy.out" 2>"$work/proxy.err" &
proxy_pid=$!

proxy_origin=
i=0
while [ "$i" -lt 50 ]; do
  if [ -s "$work/proxy.err" ]; then
    proxy_origin=$(awk '/^symveil listening on / { print $4; exit }' "$work/proxy.err")
  fi
  if [ -n "$proxy_origin" ]; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
if [ -z "$proxy_origin" ]; then
  echo "grok-smoke: proxy did not listen" >&2
  exit 1
fi

prompt='Reply with the single word ok. Do not use tools. Marker AKIAIOSFODNN7EXAMPLE'
set +e
if [ "$api" -eq 0 ]; then
  env -u XAI_API_KEY -u GROK_XAI_API_BASE_URL \
    SYMVEIL_PROXY="$proxy_origin" \
    "${repo}/scripts/symveil-grok" -p "$prompt" \
    >"$work/reply.txt" 2>"$work/grok.err"
else
  SYMVEIL_PROXY="$proxy_origin" \
    "${repo}/scripts/symveil-grok" -p "$prompt" \
    >"$work/reply.txt" 2>"$work/grok.err"
fi
grok_status=$?
set -e

if grep -E 'status=[45][0-9][0-9]' "$work/proxy.err" >/dev/null 2>&1; then
  echo "grok-smoke: upstream returned 4xx or 5xx" >&2
  exit 1
fi
if [ "$grok_status" -ne 0 ]; then
  echo "grok-smoke: grok exited ${grok_status}" >&2
  exit "$grok_status"
fi
if [ ! -s "$work/reply.txt" ]; then
  echo "grok-smoke: grok printed no reply" >&2
  exit 1
fi
responses_ok=$(grep -c 'path=/v1/responses.*status=200' "$work/proxy.err" || true)
if [ "$responses_ok" -lt 2 ]; then
  echo "grok-smoke: expected a session title and a reply, saw ${responses_ok} successful /v1/responses" >&2
  exit 1
fi

if [ "$api" -eq 0 ]; then
  if ! grep -q '@@sv:' "$work/bodies"; then
    echo "grok-smoke: captured bodies have no redaction placeholder" >&2
    exit 1
  fi
  scan=$("$capture_bin" scan --fixture "$work/canary.env" --bodies "$work/bodies")
  printf '%s\n' "$scan"
  case $scan in
    *LEAKED*)
      echo "grok-smoke: canary was not masked" >&2
      exit 1
      ;;
  esac
  case $scan in
    *masked*) ;;
    *)
      echo "grok-smoke: canary scan did not report masked" >&2
      exit 1
      ;;
  esac
else
  echo "grok-smoke: --api does not record bodies; include normalization requires the api.x.ai host" >&2
fi
