#!/bin/sh
# Synthetic smoke for Grok Build through a local SymVeil proxy.
#
# Default: the existing `grok login` session (subscription). That path does
# not use XAI_API_KEY. `--api` is the billed api.x.ai alternative and reads
# XAI_API_KEY from the environment without printing it.
#
# The script creates a private temp directory, cds there, and runs grok only
# in that directory. It refuses a git work tree and any extra path argument.
# It does not read or print ~/.grok/auth.json. It reads only default,
# session_summary, and [model.*] headers from ~/.grok/config.toml.
#
# The subscription path records redacted bodies with symveil-capture and
# checks that the canary values are absent. symveil-capture is the testing-only
# forwarder; this tree does not build it. Set SYMVEIL_CAPTURE or put the
# binary on PATH. `--api` talks to api.x.ai directly so include normalization
# sees that host, and therefore does not record bodies.
set -eu

failed=0
work=
state=
proxy_pid=
capture_pid=
grok_status=

# grep -c on two files prints "file:count", so sum one file at a time.
# tracing colors method= into method=<esc>[=. The smoke greps the plain form.
strip_ansi() {
  sed -E 's/\x1b\[[0-9;]*[[:alpha:]]//g'
}

count_matches() {
  pattern=$1
  shift
  total=0
  for file in "$@"; do
    if [ ! -f "$file" ]; then
      continue
    fi
    n=$(strip_ansi < "$file" | grep -E -c "$pattern" || true)
    total=$((total + n))
  done
  printf '%s\n' "$total"
}

filter_log() {
  if [ ! -f "$1" ]; then
    return 0
  fi
  strip_ansi < "$1" | grep -E -i -v 'authorization|bearer|cookie|x-api-key|x-grok-|auth_header|x_api_key|\bakia|\bghp_' || true
}

summarize_one() {
  label=$1
  file=$2
  echo "grok-smoke: ${label}:" >&2
  if [ ! -f "$file" ]; then
    echo "  (no log)" >&2
    return 0
  fi
  seen=0
  while IFS= read -r line; do
    case $line in
      *method=*path=*status=*)
        method=$(printf '%s\n' "$line" | sed -n 's/.*method=\([^ ]*\).*/\1/p')
        path=$(printf '%s\n' "$line" | sed -n 's/.*path=\([^ ]*\).*/\1/p')
        status=$(printf '%s\n' "$line" | sed -n 's/.*status=\([^ ]*\).*/\1/p')
        printf '  %s %s %s\n' "$method" "$path" "$status" >&2
        seen=1
        ;;
    esac
  done <<EOF
$(filter_log "$file")
EOF
  if [ "$seen" -eq 0 ]; then
    echo "  (no method/path/status lines)" >&2
  fi
}

summarize() {
  if [ -z "$work" ]; then
    return 0
  fi
  if [ -f "$work/grok.version" ]; then
    echo "grok-smoke: grok version:" >&2
    filter_log "$work/grok.version" >&2
  fi
  echo "grok-smoke: grok exit: ${grok_status:-not-run}" >&2
  echo "grok-smoke: request lines (method, path, status only):" >&2
  # The proxied event is on stdout. The listening banner is on stderr.
  summarize_one "proxy stdout" "$work/proxy.out"
  summarize_one "proxy stderr" "$work/proxy.err"
  summarize_one capture "$work/capture.err"
}

save_logs() {
  if [ -z "$work" ]; then
    return 0
  fi
  state_root=${XDG_STATE_HOME:-}
  if [ -z "$state_root" ]; then
    if [ -z "${HOME:-}" ]; then
      echo "grok-smoke: no HOME or XDG_STATE_HOME; logs were not copied" >&2
      return 0
    fi
    state_root=${HOME}/.local/state
  fi
  dest=${state_root}/symveil/grok-smoke-last
  mkdir -p "$dest"
  chmod 700 "${state_root}/symveil" "$dest"
  for name in proxy.out proxy.err grok.err capture.err grok.version; do
    if [ -f "$work/$name" ]; then
      filter_log "$work/$name" > "$dest/$name"
      chmod 600 "$dest/$name"
    fi
  done
  if [ -f "$work/reply.txt" ]; then
    filter_log "$work/reply.txt" > "$dest/grok.out"
    chmod 600 "$dest/grok.out"
  fi
  printf '%s\n' "${grok_status:-not-run}" > "$dest/grok.status"
  chmod 600 "$dest/grok.status"
  echo "grok-smoke: logs kept in ${dest}" >&2
}

cleanup() {
  if [ "$failed" -eq 1 ]; then
    summarize
    save_logs
  fi
  if [ -n "$proxy_pid" ]; then
    kill "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
  fi
  if [ -n "$capture_pid" ]; then
    kill "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
  fi
  if [ -n "$state" ]; then
    rm -rf "$state"
  fi
  if [ -n "$work" ]; then
    rm -rf "$work"
  fi
}
trap cleanup EXIT INT TERM

die() {
  echo "grok-smoke: $*" >&2
  failed=1
  exit 1
}

# stderr can be read while "symveil listening on http://<addr>" is still
# incomplete. Field four is then "http://". The launcher strips one trailing
# slash and is left with "http:/", which is not an http URL, so the client
# exits. Print the origin only when it has a loopback host and a port.
listen_origin() {
  candidate=$(awk '/^symveil listening on / { print $4; exit }' "$1")
  case $candidate in
    http://127.0.0.1:[0-9]*|http://\[::1\]:[0-9]*) ;;
    *)
      return 0
      ;;
  esac
  port=${candidate##*:}
  case $port in
    ''|*[!0-9]*) return 0 ;;
  esac
  printf '%s\n' "$candidate"
}

# GNU timeout when it works. Otherwise kill the child after the same number of
# seconds. Exit 124 means the deadline fired.
run_with_timeout() {
  secs=$1
  shift
  if command -v timeout >/dev/null 2>&1 && timeout --version >/dev/null 2>&1; then
    timeout -k 5 "$secs" "$@"
    return $?
  fi
  "$@" &
  child=$!
  (
    sleep "$secs"
    if kill -0 "$child" 2>/dev/null; then
      echo 1 > "$work/timed-out"
      kill -TERM "$child" 2>/dev/null || true
      sleep 1
      kill -KILL "$child" 2>/dev/null || true
    fi
  ) &
  watchdog=$!
  wait "$child"
  status=$?
  kill "$watchdog" 2>/dev/null || true
  wait "$watchdog" 2>/dev/null || true
  if [ -f "$work/timed-out" ]; then
    return 124
  fi
  return "$status"
}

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
      die "refusing to run outside its temp dir"
      ;;
  esac
done
if [ $# -gt 0 ]; then
  die "refusing to run outside its temp dir"
fi

if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  die "refusing to run inside a git repository"
fi

# Only default, session_summary, and [model.*] headers. Never auth.json.
check_grok_config() {
  if [ -z "${HOME:-}" ] || [ ! -f "${HOME}/.grok/config.toml" ]; then
    return 0
  fi
  if [ ! -r "${HOME}/.grok/config.toml" ]; then
    die "cannot read ~/.grok/config.toml"
  fi
  parsed=$(awk '
    function trim(s) {
      sub(/^[ \t]+/, "", s)
      sub(/[ \t]+$/, "", s)
      return s
    }
    BEGIN { section = "" }
    {
      line = $0
      sub(/\r$/, "", line)
      if (line ~ /^[ \t]*#/) next
      if (line ~ /^[ \t]*\[/) {
        hdr = line
        gsub(/[ \t]/, "", hdr)
        if (hdr == "[models]") { section = "models"; next }
        if (hdr ~ /^\[model\.[^]]+\]$/) {
          name = hdr
          sub(/^\[model\./, "", name)
          sub(/\]$/, "", name)
          print "defined\t" name
          section = "model"
          next
        }
        section = "other"
        next
      }
      if (section != "models") next
      if (line ~ /^[ \t]*(default|session_summary)[ \t]*=/) {
        key = line
        sub(/^[ \t]*/, "", key)
        sub(/[ \t]*=.*/, "", key)
        val = line
        sub(/^[^=]*=[ \t]*/, "", val)
        val = trim(val)
        q = substr(val, 1, 1)
        if (q == "\"" || q == "'\''") {
          rest = substr(val, 2)
          end = index(rest, q)
          if (end > 0) val = substr(rest, 1, end - 1)
        } else {
          sub(/[ \t]*#.*/, "", val)
          val = trim(val)
        }
        if (val != "") print "ref\t" key "\t" val
      }
    }
  ' "${HOME}/.grok/config.toml") || die "cannot read ~/.grok/config.toml"
  defined=" "
  refs=
  while IFS=$(printf '\t') read -r kind a b; do
    case $kind in
      defined) defined="${defined}${a} " ;;
      ref) refs="${refs}${a} ${b}
" ;;
    esac
  done <<EOF
$parsed
EOF
  while read -r key name; do
    [ -n "${key}" ] || continue
    case $name in
      grok|grok-*) continue ;;
    esac
    case " ${defined} " in
      *" ${name} "*) continue ;;
    esac
    die "${key} = \"${name}\" is not a [model.${name}] entry in ~/.grok/config.toml. Remove that line, and any custom SymVeil [model] table, when using the subscription path. Built-in ids such as grok-4.6 do not need a [model] table."
  done <<EOF
$refs
EOF
}
check_grok_config

timeout_secs=${GROK_SMOKE_TIMEOUT:-120}
case $timeout_secs in
  ''|*[!0-9]*|0)
    die "GROK_SMOKE_TIMEOUT must be a positive number of seconds"
    ;;
esac

script_dir=$(unset CDPATH; cd -- "$(dirname -- "$0")" && pwd) || exit 1
repo=$(cd -- "${script_dir}/.." && pwd) || exit 1

work=$(mktemp -d "${TMPDIR:-/tmp}/grok-smoke.XXXXXX")
chmod 700 "$work"

cd "$work" || die "refusing to run outside its temp dir"
here=$(pwd -P)
work_phys=$(cd -- "$work" && pwd -P) || exit 1
if [ "$here" != "$work_phys" ]; then
  die "refusing to run outside its temp dir"
fi
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  die "temp dir is inside a git repository"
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
  die "symveil binary not found"
fi

if ! command -v grok >/dev/null 2>&1; then
  die "grok is not on PATH"
fi

grok --version > "$work/grok.version" 2>&1 || true
echo "grok-smoke: grok version: $(filter_log "$work/grok.version")" >&2
# `[unified]` is literal. A case pattern would treat the brackets as a class.
if printf '%s\n' "$(cat "$work/grok.version")" | grep -F '[unified]' >/dev/null 2>&1 \
  || printf '%s\n' "$(cat "$work/grok.version")" | grep -E '^grok 2[.]' >/dev/null 2>&1; then
  if [ "$api" -eq 0 ]; then
    die "this grok is the unified build. Subscription model calls are made by the agent-host daemon to https://api2.cursor.sh, not through the local proxy. The stored login is not sent to a custom model endpoint. Closest option: rerun with --api, XAI_API_KEY, and GROK_DEFAULT_MODEL. That is API-key billing, not the subscription session"
  fi
  echo "grok-smoke: unified build; the API path needs GROK_DEFAULT_MODEL so the daemon calls the proxy" >&2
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
  die "symveil-capture is required to check the canary and was not found"
fi

# Two assignments, so symveil-capture scan treats the file as dotenv.
# Both values are builtin secret shapes and are also in the prompt.
aws_canary=AKIAIOSFODNN7EXAMPLE
github_canary=ghp_cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1
printf '%s\n' "CANARY_TOKEN=${aws_canary}" "CANARY_GITHUB=${github_canary}" > "$work/canary.env"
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
    die "symveil-capture did not listen"
  fi
  echo "grok-smoke: capture listening ${capture_url}" >&2
  upstream_base=$capture_url
else
  if [ -z "${XAI_API_KEY:-}" ]; then
    die "--api needs XAI_API_KEY in the environment; the value is not printed"
  fi
  upstream_base=https://api.x.ai
fi

# The vault must not land in this temp project. The proxy refuses that.
state=$(mktemp -d "${TMPDIR:-/tmp}/grok-smoke-state.XXXXXX")
chmod 700 "$state"
export SYMVEIL_STATE="$state"
# The proxied line (method, path, status) is written to stdout.
NO_COLOR=1 RUST_LOG=symveil=info,symveil_core=info "$symveil_bin" proxy \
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
    proxy_origin=$(listen_origin "$work/proxy.err")
  fi
  if [ -n "$proxy_origin" ]; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
if [ -z "$proxy_origin" ]; then
  die "proxy did not listen"
fi
echo "grok-smoke: proxy listening ${proxy_origin}" >&2

prompt="Reply with the single word ok. Do not use tools. Marker ${aws_canary} Marker ${github_canary}"
echo "grok-smoke: running grok" >&2
set +e
# -p is headless. --trust records this temp dir so a folder prompt cannot
# read stdin. dontAsk and an empty --tools list do not approve tools.
# --yolo / --always-approve are not passed. stdin is /dev/null.
if [ "$api" -eq 0 ]; then
  run_with_timeout "$timeout_secs" \
    env -u XAI_API_KEY -u GROK_XAI_API_BASE_URL \
    GROK_DISABLE_AUTOUPDATER=1 \
    SYMVEIL_PROXY="$proxy_origin" \
    "${repo}/scripts/symveil-grok" -p "$prompt" \
    --trust \
    --no-auto-update \
    --no-ask-user \
    --no-plan \
    --no-subagents \
    --disable-web-search \
    --permission-mode dontAsk \
    --max-turns 1 \
    --no-wait-for-background \
    --tools "" \
    >"$work/reply.txt" 2>"$work/grok.err" </dev/null
else
  run_with_timeout "$timeout_secs" \
    env GROK_DISABLE_AUTOUPDATER=1 \
    SYMVEIL_PROXY="$proxy_origin" \
    "${repo}/scripts/symveil-grok" -p "$prompt" \
    --trust \
    --no-auto-update \
    --no-ask-user \
    --no-plan \
    --no-subagents \
    --disable-web-search \
    --permission-mode dontAsk \
    --max-turns 1 \
    --no-wait-for-background \
    --tools "" \
    >"$work/reply.txt" 2>"$work/grok.err" </dev/null
fi
grok_status=$?
set -e
echo "grok-smoke: grok finished exit=${grok_status}" >&2

if [ "$grok_status" -eq 124 ]; then
  die "grok timed out after ${timeout_secs}s"
fi
if grep -E -h 'status=[45][0-9][0-9]' "$work/proxy.out" "$work/proxy.err" >/dev/null 2>&1; then
  die "upstream returned 4xx or 5xx"
fi
if [ "$grok_status" -ne 0 ]; then
  die "grok exited ${grok_status}"
fi
if [ ! -s "$work/reply.txt" ]; then
  die "grok printed no reply"
fi

proxy_hits=$(count_matches 'method=[A-Z]+ path=/v1/' "$work/proxy.out" "$work/proxy.err")
if [ "${proxy_hits:-0}" -eq 0 ]; then
  die "grok did not use the proxy"
fi
# Built-in models post {base}/responses. Chat-completions and messages are
# the other sampler paths. Any HTTP 200 on those counts. The line is
# `proxied method=POST path=/v1/responses ... status=200` on stdout.
model_ok=$(count_matches \
  'path=/v1/(responses|chat/completions|messages)([[:space:]]|$).*status=200' \
  "$work/proxy.out" "$work/proxy.err")
if [ "${model_ok:-0}" -lt 1 ]; then
  die "expected a model call through the proxy, saw ${proxy_hits} requests and ${model_ok:-0} successful model calls"
fi

if [ "$api" -eq 0 ]; then
  echo "grok-smoke: scan" >&2
  if ! grep -q '@@sv:' "$work/bodies"; then
    die "captured bodies have no redaction placeholder"
  fi
  scan=$("$capture_bin" scan --fixture "$work/canary.env" --bodies "$work/bodies")
  printf '%s\n' "$scan"
  case $scan in
    *LEAKED*)
      die "canary was not masked"
      ;;
  esac
  case $scan in
    *masked*) ;;
    *)
      die "canary scan did not report masked"
      ;;
  esac
else
  echo "grok-smoke: --api does not record bodies; include normalization requires the api.x.ai host" >&2
fi
