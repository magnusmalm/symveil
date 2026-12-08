# Shared by scripts/symveil-claude and scripts/symveil-grok.
# Sets symveil_proxy to the origin (no /v1 suffix) or exits without returning
# when the proxy is not reachable. Does not print API keys or tokens.

symveil_prepare() {
  symveil_host=${SYMVEIL_HOST:-127.0.0.1}
  symveil_port=${SYMVEIL_PORT:-8787}
  if [ -n "${SYMVEIL_PROXY:-}" ]; then
    symveil_proxy=${SYMVEIL_PROXY}
  else
    symveil_proxy="http://${symveil_host}:${symveil_port}"
  fi
  symveil_proxy=${symveil_proxy%/}

  case ${symveil_proxy} in
    *[[:cntrl:]]*)
      echo "symveil: proxy URL contains a control character; not starting the client" >&2
      exit 1
      ;;
  esac

  case ${symveil_proxy} in
    http://*|https://*) ;;
    *)
      echo "symveil: proxy URL must be http or https; not starting the client" >&2
      exit 1
      ;;
  esac

  # Drop userinfo so a URL that embeds a secret is not written to stderr.
  symveil_label=${symveil_proxy}
  case ${symveil_label} in
    *://*@*)
      symveil_scheme=${symveil_label%%://*}
      symveil_rest=${symveil_label#*://}
      symveil_rest=${symveil_rest##*@}
      symveil_label="${symveil_scheme}://${symveil_rest}"
      ;;
  esac

  if ! command -v curl >/dev/null 2>&1; then
    echo "symveil: curl is required to check the proxy; not starting the client" >&2
    exit 1
  fi

  symveil_health=$(
    curl --proto '=http,https' -fsS --max-time 3 "${symveil_proxy}/health" 2>/dev/null
  ) || {
    echo "symveil: proxy at ${symveil_label} is not reachable; not starting the client" >&2
    exit 1
  }

  # A state directory path has to fit. The cap still rejects a request body.
  if [ "${#symveil_health}" -gt 4096 ]; then
    echo "symveil: proxy health check returned an unexpected body; not starting the client" >&2
    exit 1
  fi

  if ! command -v python3 >/dev/null 2>&1; then
    echo "symveil: python3 is required to read the proxy identity; not starting the client" >&2
    exit 1
  fi

  symveil_expect_state=
  if [ -n "${SYMVEIL_STATE:-}" ]; then
    if [ -d "$SYMVEIL_STATE" ]; then
      symveil_expect_state=$(unset CDPATH; cd -- "$SYMVEIL_STATE" && pwd -P) || exit 1
    else
      symveil_expect_state=$SYMVEIL_STATE
    fi
  fi

  # Same identity as symveil-up: status ok, a positive pid, and a state
  # directory. When SYMVEIL_STATE is set it has to match. A listener that only
  # reports status is not this proxy.
  printf '%s' "$symveil_health" | SYMVEIL_EXPECT_STATE="$symveil_expect_state" python3 -c '
import json, os, sys
raw = sys.stdin.read()
try:
    data = json.loads(raw)
except Exception:
    sys.exit(2)
if data.get("status") != "ok":
    sys.exit(2)
pid = data.get("pid")
state = data.get("state")
if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or not isinstance(state, str) or state == "":
    sys.exit(2)
expect = os.environ.get("SYMVEIL_EXPECT_STATE", "")
if expect and state != expect:
    sys.exit(2)
' || {
    echo "symveil: proxy health check did not identify this proxy; not starting the client" >&2
    exit 1
  }

  # The proxy writes this file before it listens. Do not print the value.
  # A health state whose directory does not exist is a test listener; a real
  # proxy's state directory is on disk and must contain the file.
  symveil_launch_token=
  symveil_token_dir=$(printf '%s' "$symveil_health" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    raise SystemExit(0)
state = data.get("state")
if isinstance(state, str):
    sys.stdout.write(state)
')
  if [ -n "$symveil_token_dir" ] && [ -d "$symveil_token_dir" ]; then
    symveil_token_file="${symveil_token_dir}/launch.token"
    if [ ! -f "$symveil_token_file" ] || [ ! -r "$symveil_token_file" ]; then
      echo "symveil: proxy state has no launch token; not starting the client" >&2
      exit 1
    fi
    symveil_launch_token=$(tr -d ' \t\r\n' < "$symveil_token_file")
    case $symveil_launch_token in
      ''|*[!0-9a-fA-F]*)
        echo "symveil: launch token file is not a hex token; not starting the client" >&2
        exit 1
        ;;
    esac
  fi
}

# Executing this file does nothing useful. The launch scripts source it.
case ${0##*/} in
  symveil-common.sh)
    echo "symveil: this file is sourced by symveil-claude and symveil-grok" >&2
    exit 1
    ;;
esac
