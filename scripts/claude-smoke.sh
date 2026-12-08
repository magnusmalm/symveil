#!/bin/sh
# Synthetic smoke for Claude Code through a local SymVeil proxy.
#
# Uses the existing claude.ai login (Pro/Max OAuth). The process unsets
# ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN so a shell key cannot select
# API billing. The script does not read or print ~/.claude credentials.
#
# It creates a private temp directory, cds there, and runs claude only in
# that directory. It refuses a git work tree and any extra path argument.
# symveil-capture sits in front of https://api.anthropic.com and checks
# that the canary values are absent. This tree does not build that binary.
# Set SYMVEIL_CAPTURE or put it on PATH.
set -eu

failed=0
work=
state=
proxy_pid=
capture_pid=
claude_status=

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
  strip_ansi < "$1" | grep -E -i -v 'authorization|bearer|cookie|x-api-key|sk-ant-|\bakia|\bghp_' || true
}

summarize_one() {
  label=$1
  file=$2
  echo "claude-smoke: ${label}:" >&2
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
  if [ -f "$work/claude.version" ]; then
    echo "claude-smoke: claude version:" >&2
    filter_log "$work/claude.version" >&2
  fi
  echo "claude-smoke: claude exit: ${claude_status:-not-run}" >&2
  echo "claude-smoke: claude stdout (filtered, first 20 lines):" >&2
  filter_log "$work/reply.txt" | head -n 20 >&2 || true
  echo "claude-smoke: claude stderr (filtered, first 20 lines):" >&2
  filter_log "$work/claude.err" | head -n 20 >&2 || true
  echo "claude-smoke: request lines (method, path, status only):" >&2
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
      echo "claude-smoke: no HOME or XDG_STATE_HOME; logs were not copied" >&2
      return 0
    fi
    state_root=${HOME}/.local/state
  fi
  dest=${state_root}/symveil/claude-smoke-last
  mkdir -p "$dest"
  chmod 700 "${state_root}/symveil" "$dest"
  for name in proxy.out proxy.err claude.err capture.err claude.version; do
    if [ -f "$work/$name" ]; then
      filter_log "$work/$name" > "$dest/$name"
      chmod 600 "$dest/$name"
    fi
  done
  if [ -f "$work/reply.txt" ]; then
    filter_log "$work/reply.txt" > "$dest/claude.out"
    chmod 600 "$dest/claude.out"
  fi
  printf '%s\n' "${claude_status:-not-run}" > "$dest/claude.status"
  chmod 600 "$dest/claude.status"
  echo "claude-smoke: logs kept in ${dest}" >&2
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
  echo "claude-smoke: $*" >&2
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

while [ $# -gt 0 ]; do
  case $1 in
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

timeout_secs=${CLAUDE_SMOKE_TIMEOUT:-120}
case $timeout_secs in
  ''|*[!0-9]*|0)
    die "CLAUDE_SMOKE_TIMEOUT must be a positive number of seconds"
    ;;
esac

script_dir=$(unset CDPATH; cd -- "$(dirname -- "$0")" && pwd) || exit 1
repo=$(cd -- "${script_dir}/.." && pwd) || exit 1

work=$(mktemp -d "${TMPDIR:-/tmp}/claude-smoke.XXXXXX")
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

# Synthetic thinking round trip. A local mock returns a placeholder inside
# thinking_delta. The next request echoes that block. The mock must not see
# the keyword. Real Claude and symveil-capture are not required.
if [ "${SYMVEIL_SMOKE_SYNTHETIC:-}" = "1" ]; then
  term=zephyrmarkerqq
  printf '%s\n' "$term" > "$work/keywords.txt"
  chmod 600 "$work/keywords.txt"
  cat > "$work/symveil.toml" <<'EOF'
[proxy]
listen = "127.0.0.1"

[redact]
learned = false
keywords = "keywords.txt"
EOF
  cat > "$work/mock.py" <<'PY'
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        with open(HITS, "ab") as handle:
            handle.write(body + b"\n")
        text = body.decode("utf-8", "replace")
        start = text.find("@@sv:")
        end = text.find("@@", start + 5) if start >= 0 else -1
        token = text[start:end + 2] if start >= 0 and end > start else "@@sv:0123456789abcdef@@"
        payload = (
            'event: content_block_delta\n'
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"consider %s"}}\n\n'
            % token
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, _format, *_args):
        return

HITS = ""

def main():
    global HITS
    import sys
    HITS = sys.argv[1]
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(sys.argv[2], "w", encoding="utf-8") as handle:
        handle.write("http://127.0.0.1:%s\n" % server.server_address[1])
    server.serve_forever()

if __name__ == "__main__":
    main()
PY
  python3 "$work/mock.py" "$work/hits" "$work/mock.url" &
  capture_pid=$!
  mock_url=
  i=0
  while [ "$i" -lt 50 ]; do
    if [ -s "$work/mock.url" ]; then
      mock_url=$(awk 'NR==1 { print; exit }' "$work/mock.url")
    fi
    if [ -n "$mock_url" ]; then
      break
    fi
    i=$((i + 1))
    sleep 0.1
  done
  if [ -z "$mock_url" ]; then
    die "synthetic upstream did not listen"
  fi
  # The vault must not land in this temp project. The proxy refuses that.
  state=$(mktemp -d "${TMPDIR:-/tmp}/claude-smoke-state.XXXXXX")
  chmod 700 "$state"
  export SYMVEIL_STATE="$state"
  NO_COLOR=1 RUST_LOG=symveil=info,symveil_core=info "$symveil_bin" proxy \
    --repo "$work" \
    --config "$work/symveil.toml" \
    --port 0 \
    --no-learned \
    --keywords "$work/keywords.txt" \
    --openai-base http://127.0.0.1:9 \
    --anthropic-base "$mock_url" \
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
  if [ ! -r "$state/launch.token" ]; then
    die "launch token was not written"
  fi
  launch=$(tr -d ' \t\r\n' < "$state/launch.token")
  curl -sS -D "$work/first.hdr" -o "$work/first.body" \
    -H 'content-type: application/json' \
    -H 'anthropic-version: 2023-06-01' \
    -H "x-symveil-launch: ${launch}" \
    --data "{\"model\":\"claude-test\",\"max_tokens\":16,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"note ${term}\"}]}" \
    "${proxy_origin}/v1/messages" || die "first request failed"
  if grep -q "$term" "$work/first.body"; then
    die "thinking was restored"
  fi
  if ! grep -q '@@sv:' "$work/first.body"; then
    die "thinking delta had no placeholder"
  fi
  token=$(sed -n 's/.*"thinking":"consider \(@@sv:[0-9a-fA-F]*@@\)".*/\1/p' "$work/first.body")
  if [ -z "$token" ]; then
    die "could not read the thinking placeholder"
  fi
  curl -sS -o "$work/second.body" \
    -H 'content-type: application/json' \
    -H 'anthropic-version: 2023-06-01' \
    -H "x-symveil-launch: ${launch}" \
    --data "{\"model\":\"claude-test\",\"max_tokens\":16,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"continue\"},{\"role\":\"assistant\",\"content\":[{\"type\":\"thinking\",\"thinking\":\"consider ${token}\",\"signature\":\"sig-synthetic\"},{\"type\":\"text\",\"text\":\"ok\"}]}]}" \
    "${proxy_origin}/v1/messages" || die "second request failed"
  if grep -q "$term" "$work/hits"; then
    die "upstream saw the keyword"
  fi
  if ! grep -q "$token" "$work/hits"; then
    die "upstream did not receive the placeholder"
  fi
  echo "claude-smoke: thinking round trip kept the placeholder"
  exit 0
fi

if ! command -v claude >/dev/null 2>&1; then
  die "claude is not on PATH"
fi

claude --version > "$work/claude.version" 2>&1 || true
echo "claude-smoke: claude version: $(filter_log "$work/claude.version")" >&2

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
if [ -z "$capture_bin" ]; then
  die "symveil-capture is required to check the canary and was not found"
fi

aws_canary=AKIAIOSFODNN7EXAMPLE
github_canary=ghp_cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1cD1
printf '%s\n' "CANARY_TOKEN=${aws_canary}" "CANARY_GITHUB=${github_canary}" > "$work/canary.env"
chmod 600 "$work/canary.env"
# A name term equal to a built-in tool, a symbol the loader must drop, and a
# symbol equal to a thinking-mode token. Tool names and thinking.type have to
# survive. Descriptions and message text may still be redacted.
# This file is the only learned state the smoke loads.
cat > "$work/learned.toml" <<'EOF'
version = 1

[names]
terms = ["Bash"]

[[symbols]]
name = "learned-symbol-0000000000000001"
regex = "\\bRead\\b"

[[symbols]]
name = "learned-symbol-0000000000000002"
regex = "\\badaptive\\b"
EOF
chmod 600 "$work/learned.toml"
cat > "$work/symveil.toml" <<'EOF'
[proxy]
listen = "127.0.0.1"

[redact]
learned = "learned.toml"
EOF

"$capture_bin" forward \
  --listen 127.0.0.1:0 \
  --upstream https://api.anthropic.com \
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
echo "claude-smoke: capture listening ${capture_url}" >&2

# The vault must not land in this temp project. The proxy refuses that.
if [ -z "$state" ]; then
  state=$(mktemp -d "${TMPDIR:-/tmp}/claude-smoke-state.XXXXXX")
  chmod 700 "$state"
  export SYMVEIL_STATE="$state"
fi
# The proxied line (method, path, status) is written to stdout.
# OpenAI base is a dead port so a stray /v1/models call is not a model 200.
NO_COLOR=1 RUST_LOG=symveil=info,symveil_core=info "$symveil_bin" proxy \
  --repo "$work" \
  --config "$work/symveil.toml" \
  --port 0 \
  --openai-base http://127.0.0.1:9 \
  --anthropic-base "$capture_url" \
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
echo "claude-smoke: proxy listening ${proxy_origin}" >&2

prompt="Reply with the single word ok. Do not use tools. Marker ${aws_canary} Marker ${github_canary}"
echo "claude-smoke: running claude" >&2
set +e
# -p is headless. An empty --tools list and mcp__* denial do not approve
# tools. --dangerously-skip-permissions and --bare are not passed. --bare
# does not read the OAuth login. stdin is /dev/null.
run_with_timeout "$timeout_secs" \
  env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
  SYMVEIL_PROXY="$proxy_origin" \
  "${repo}/scripts/symveil-claude" -p "$prompt" \
  --tools "" \
  --disallowed-tools "mcp__*" \
  --permission-mode dontAsk \
  --permission-prompts none \
  --max-turns 1 \
  >"$work/reply.txt" 2>"$work/claude.err" </dev/null
claude_status=$?
set -e
echo "claude-smoke: claude finished exit=${claude_status}" >&2
echo "claude-smoke: environment handed to claude (names only):" >&2
if [ -f "$work/claude.err" ]; then
  grep -E '^symveil-claude: child-env' "$work/claude.err" >&2 || true
fi
echo "claude-smoke: claude stdout (filtered, first 20 lines):" >&2
filter_log "$work/reply.txt" | head -n 20 >&2 || true
echo "claude-smoke: claude stderr (filtered, first 20 lines):" >&2
filter_log "$work/claude.err" | head -n 20 >&2 || true

if [ "$claude_status" -eq 124 ]; then
  die "claude timed out after ${timeout_secs}s"
fi
if ! grep -q 'ANTHROPIC_BASE_URL=set' "$work/claude.err" \
  || ! grep -q 'proxy-match=yes' "$work/claude.err"; then
  die "ANTHROPIC_BASE_URL was not set to the proxy origin in the environment handed to claude"
fi
if grep -E -h 'status=[45][0-9][0-9]' "$work/proxy.out" "$work/proxy.err" >/dev/null 2>&1; then
  die "upstream returned 4xx or 5xx"
fi
if [ "$claude_status" -ne 0 ]; then
  die "claude exited ${claude_status}"
fi
if [ ! -s "$work/reply.txt" ]; then
  die "claude printed no reply"
fi

proxy_hits=$(count_matches 'method=[A-Z]+ path=/v1/' "$work/proxy.out" "$work/proxy.err")
if [ "${proxy_hits:-0}" -eq 0 ]; then
  die "claude did not use the proxy: ANTHROPIC_BASE_URL was set to the proxy origin and Claude answered without sending a request"
fi
# count_tokens is /v1/messages/count_tokens and does not match this pattern.
model_ok=$(count_matches \
  'path=/v1/messages([[:space:]]|$).*status=200' \
  "$work/proxy.out" "$work/proxy.err")
if [ "${model_ok:-0}" -lt 1 ]; then
  die "expected a model call through the proxy, saw ${proxy_hits} requests and ${model_ok:-0} successful model calls"
fi

if grep -E -q '"name"[[:space:]]*:[[:space:]]*"@@sv:' "$work/bodies" \
  || grep -E -q '"tool_use_id"[[:space:]]*:[[:space:]]*"@@sv:' "$work/bodies" \
  || grep -E -q '"call_id"[[:space:]]*:[[:space:]]*"@@sv:' "$work/bodies" \
  || grep -E -q '"tool_call_id"[[:space:]]*:[[:space:]]*"@@sv:' "$work/bodies"; then
  die "a tool name or tool id was rewritten into a placeholder"
fi
if ! grep -E -q '"type"[[:space:]]*:[[:space:]]*"adaptive"' "$work/bodies"; then
  die "thinking.type was rewritten"
fi
if grep -E -q '"thinking"[^}]*"type"[[:space:]]*:[[:space:]]*"@@sv:' "$work/bodies"; then
  die "thinking.type was rewritten into a placeholder"
fi

echo "claude-smoke: scan" >&2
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
