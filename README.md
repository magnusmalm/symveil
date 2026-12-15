# SymVeil

Local redaction proxy so cloud coding agents never see your secrets.

![demo](assets/demo.gif)

SymVeil is a local proxy that sits between a coding agent and a cloud model. This tree is the free tier: it masks secrets before a request leaves the machine and restores them in the response, including streamed server-sent events.

The vault and the audit log stay on the machine. The vault file is encrypted; the key sits next to it. Upstream sees placeholders of the form `@@sv:0123abcd@@` instead of the secret.

The free tier masks secrets, and company, product, project, and person names listed in `[redact.names]`. The identifier index is the Pro plugin at [symveil.dev](https://symveil.dev).

Inline image, document, and file blocks are withheld by default and replaced with a short text note. A remote `http` or `https` image URL is left in place. See [Binary content](#binary-content).

## What it masks

Builtin rules, always on:

- AWS access key ids
- GitHub PATs (classic and fine-grained)
- Slack tokens (`xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-`) with a body of 10 to 256 characters
- Google API keys
- Stripe live secrets
- PEM private keys
- GitLab personal access tokens (`glpat-` plus 16 or more characters)
- Azure `AccountKey=` values
- Quoted `api_key`, `apikey`, `secret`, `token`, and `password` assignments (the value only), including a JSON object whose key is one of those words. The same walk scans JSON object keys and the decimal text of JSON numbers.
- `.env` assignments whose names are uppercase and end in `_KEY`, `_SECRET`, `_TOKEN`, `_PASSWORD`, or `_PASS`. A leading `export`, spaces around `=`, an optional quote before the name (a docker inspect `Env` entry), single or double quotes around the value, and a trailing `#` comment are recognized. An unquoted value may contain spaces and runs until that comment. Only the value is masked. A pytest `environ({...})` or Python dict with the same kind of name is masked the same way. Those suffix rules apply in any text.
- Every assignment value in a dotenv file, including names the suffix rules skip (a database password, a session secret, the whole `postgres://` URL). This is on by default (`dotenv = true`). It does not stop a tool from reading the file. It rewrites the values in the request that passes through the proxy. The rule runs only when the text is a dotenv file, or when that same text names a dotenv path. A dotenv file has at least two `KEY=VALUE` lines and every other non-blank line is a `#` comment. A leading `export`, quotes, a trailing `#` comment, and a `cat -n` prefix (`     1|` or `     1→`) are recognized. A path is `.env`, `.env.local`, and the other dotted suffixes, or a filename that ends in `.env` after `/` or `\`. `process.env` and `std::env` are not paths. A single assignment in prose stays on the suffix and URL-password rules, so the user and host of a lone URL stay visible. A file that is only `KEY=VALUE` lines is treated as dotenv, including a makefile written that way. A source file that mentions `.env` and also has line-start assignments has those values masked. Ordinary code is left alone. Set `dotenv = false` to keep only the suffix rules and the known token shapes. `symveil check` prints `dotenv on` or `dotenv off`.
- A password glued to `-p` when it contains a digit, and a password after `--password` or `--pass`
- Two adjacent double-quoted string literals whose concatenation is a builtin secret (both literals are masked). A split that does not form a real token is left as written.
- An AWS secret access key labeled `SecretAccessKey`, `AWS_SECRET_ACCESS_KEY`, or `aws_secret` (40 characters from `A-Za-z0-9/+=`). An unlabeled 40-character string, including SHA-1, stays.
- An AWS access key id or secret access key split across a newline, a `"…" + "…"` join, two JSON string fields, or two adjacent text chunks. Both pieces are masked. `symveil check` does not add a switch for this; turn the rules off with `[redact.builtin]` names `split-aws-key` and `aws-secret-access-key`.
- The username in `/home/<user>/…`, `/Users/<user>/…`, `C:\Users\<user>\…`, and `~user`. Only the username is masked, and restore puts it back. The process username is also masked as a bare word. Common account names (`ubuntu`, `user`, `admin`, `root`, and a few others) are not masked as bare words unless `username` is set. `~/` with no name stays. `https://example.com/home/index` stays, because a word character sits in front of `/home`. This is on by default (`home_paths = true`). It does not stop a tool from reading the directory. It rewrites the username in the request that passes through the proxy. `symveil check` prints `home_paths on` or `home_paths off`.
- OpenAI keys: `sk-` plus 48 alphanumeric characters, and `sk-proj-`, `sk-admin-`, and `sk-svcacct-` keys with a body of at least 32 characters
- Anthropic keys that start with `sk-ant-`
- JWTs with three base64url segments, with or without `=` padding, and a header starting with `eyJ`
- Standard and URL-safe base64 (16 characters or longer, padding optional) when the decoded text contains a builtin secret. Decoding stops after two layers and 64 KiB. A base64 blob of at least 32 characters is also masked when its plaintext is a single credential-like word, so an opaque secret that is not itself a token shape does not have to be sent through. `high_entropy` stays off and still does not mask a raw token that does not decode to text.
- The password in a URL with userinfo (`scheme://user:password@host`), including a password that contains `:`. The user and host stay.

Assignment and URL-password values shorter than 8 characters, all-numeric assignment values, and whole-value placeholders such as `changeme`, `password`, and `${VAR}` are left in place. A longer secret that merely contains one of those words is masked. `TOKEN_LIMIT=4096` is not treated as a secret name. A secret-shaped name mentioned mid-line is not an assignment. `sk-ant-` stays on the Anthropic rule.

It also masks IPv4 and IPv6 addresses (keeping `127.0.0.1`, `0.0.0.0`, `255.255.255.255`, and `::1`) and hostnames under the configured internal domains, including a label that contains `_`. An address has to stand on its own, so a Rust path such as `std::env` is left alone. Add your own secret rules under `[[redact.secrets]]`. The name has to be one you choose: a name that matches a builtin detector is rejected at startup.

`[redact.names]` masks a list of terms, person names, and project-code regexes. A term is matched case-insensitively, with `-`, `_`, or `.` between letters, and with a Swedish genitive `-s` or a common suffix (`-en`, `-et`, `-ar`, `-or`, `-er`, and the definite plurals). `Exempla` matches `EXEMPLA`, `exempla_` (including the underscore), `Exem-pla`, and `Exemplas`. A trailing `-`, `_`, or `.` is part of the match when it ends the token, and stays in place when more letters follow (`tundrahorn_fan_init`). It does not match `exempel`. A term needs at least three letters or digits, so `TDH` matches `TDH_FAN_MAX` and does not match inside an unrelated word. A regex such as `TDH-\d+` is used as written. `people = ["Ren Testdotter"]` matches `Ren Testdotter`, `REN TESTDOTTER`, `Testdotter, Ren`, and each of those tokens on a word boundary (`Hello Ren.`). It does not match `render`, `rental`, or `parent`. A person token shorter than three letters or digits is rejected. The placeholder restores to the exact matched text. Usernames and whole paths are not a separate rule: a path is masked only where a configured term or person token appears. The `deny` list and `patterns` list are still the identifier plugin's inputs and do nothing in this build.

Each rule has an action. `redact` is the default: the proxy replaces the match and restores it in the response. `warn` forwards the original, writes an audit entry, and logs a warning. `block` returns HTTP 400 and does not call upstream. A config that omits `action` keeps the `redact` behavior.

Set `high_entropy = true` under `[redact]` to also mask tokens of 32 to 4096 characters whose Shannon entropy is at least 4.5 bits per character. It is off by default. Hex strings, UUIDs, and tokens that start with `sha1-`, `sha256-`, `sha384-`, or `sha512-` are skipped. Other long base64 blobs are still masked, which is why the switch stays off.

An allow entry does not exempt a secret or a personal-data match.

## Optional personal data

Email addresses are masked on every request. Phone numbers and Swedish identity numbers stay off unless you opt in. Person names are masked only when listed under `[redact.names]` `people`. There is no built-in list of people.

```toml
[redact.pii]
email = true
phone = true
personnummer = true
```

`phone` and `personnummer` default to `false`. `email = false` does not turn the email rule off.

`email` matches an address with a dotted domain, such as `ada@example.com`. `user@host` and `user@localhost` stay, because there is no dot. `git@github.com:org/repo.git` stays too: a colon followed by a path is an ssh/scp remote. `git@github.com` with no colon is masked, and so is `user@box.local`, because those shapes are also mailboxes. `user@10.1.2.3` is not an email; a public address there is still masked by the IP rule.

`phone` matches E.164 numbers that start with `+`, and common Swedish numbers: `070-123 45 67`, `0701234567`, `08-123 456 78`, `08-12345678`, `+46 70 123 45 67`, `+46 (0) 70 …`. Spaces, hyphens, and parentheses are separators. A leading `00` is accepted when the rest is grouped (`0046 70 …`). Dotted numbers (`+1.2.3`, `+1.202.555.0143`, `+46.70…`) are not phones, so version strings stay. A compact landline with no separator (`0812345678`) stays; write it with a hyphen or as `+46…`. A compact `0046…` with no separator stays for the same reason. A 10-digit mobile with no separator is masked, so an order number with that exact shape is too. Groups are short (at most four digits, or eight in the last group), which keeps a following personnummer or order number intact. A later group that would make the number the wrong length is left outside the match, so `070-123 45 67 2024` still masks the phone.

`personnummer` matches Swedish personnummer and samordningsnummer. Both the 10-digit and 12-digit forms are accepted, with or without one `-` or `+`. A samordningsnummer is the same shape with the day in 61–91 (the real day plus 60). The 10-digit payload has to pass the Luhn check, and the day has to be possible. A 12-digit year has to fall in 1800–2099, and February 29 only when that year is a leap year. A 10-digit number has no century, so February 29 is accepted when some year 1800–2099 with those two digits is a leap year (`00` can be 2000; `99` cannot). `2024-11-10`, a git SHA, and `123456789012` stay. So does `ORD-20990101-9993` and `v209901019993`, because a hyphen or a letter glued to the digits is an order number or a version tag, not an identity number written on its own. A bare number that is both a valid identity number and an order number cannot be told apart, so it is masked. Spaces, as in `20990101 - 9993`, are not a supported form.

Matches use the `pii` category. The audit log stores the category, the rule (`email`, `phone-e164`, `phone-se`, `personnummer`, or `samordningsnummer`), and the length. It does not store the original value. The vault on this machine still stores it, so the reply can be restored.

## Quickstart

```bash
cargo build --release
```

The binary is `target/release/symveil`. The system allocator is the default. `cargo build --release --features mimalloc` links mimalloc instead. That feature stays off unless the build asks for it.

A `v*` tag runs `.github/workflows/release.yml`. That workflow builds `symveil` for Linux x86_64, Linux aarch64, macOS Intel, and macOS Apple silicon, and it uploads each archive with a SHA-256 checksum. It does not open a GitHub Release, push a Homebrew formula, or publish a crate. The crates stay `publish = false`. See `RELEASING.md`.

Mask a secret on stdin:

```bash
printf '%s\n' 'export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE' \
  | ./target/release/symveil redact --repo .
```

`redact` writes the masked text to stdout and a count to stderr. `restore` reverses a placeholder stream. The proxy is what an agent should use.

Verify the settings before starting the proxy:

```bash
./target/release/symveil check --repo .
```

`check` prints the config `proxy` will use and does not listen. The report names the config file, or says that none was found and defaults are in use. It names the repo root, the vault, and the audit log, and whether those files exist and are writable. When `audit_buffered` is true, the report says a crash can lose the last lines still in the buffer. It names the binary mode, which personal-data detectors are on, `internal_domains`, and the counts of `names.terms` and `names.people`. Counts only: the names are not printed. It names the learned-file path, whether that file loaded, and its mode. The learned counts are the rows the proxy enforces: `terms` and `people` (name matcher), `secrets`, `emails`, `ips`, `hosts`, `domains`, and `symbols` (one literal automaton, plus any real regex), and `keeps` (allow list). `skips` are remembered and are not rules. `common_words` is how many symbol, host, and domain rules are in the file and are not enforced, because they are ordinary English, a Claude or OpenAI tool name, a JSON Schema keyword, an agent field name, or a very short token. Counts only: the values are not printed. The line also has the upstream bases, the listen port, and whether the port is free.

Warnings are part of the report. The process still exits 0. `--strict` exits 2 when any warning is present:

- binary mode is `pass`
- no config file was found
- a learned file is configured but missing or unreadable
- the learned file or the vault is more permissive than mode `0600`
- the learned file, the vault, or the config is tracked by git or would be committed
- personal-data detectors are off
- `names.terms` is empty
- an upstream base is not `https` and not a loopback host
- the config has an unknown key

`--json` prints the same report as JSON. `--sample notes.txt` (or `--sample -` for stdin) counts replacements by category and does not print the input. `--reveal` with `--sample` prints the matched values and marks that output local only. Do not share `--reveal` output.

`symveil proxy --check` and `symveil proxy --dry-run` print this report and exit. Starting the proxy prints a shorter form of the same summary.

Run the proxy:

```bash
./target/release/symveil proxy --port 8787 --openai-base https://api.openai.com
```

This listens on `127.0.0.1` only. Point a client at it:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
```

`ANTHROPIC_BASE_URL` has no `/v1` suffix; Claude Code appends `/v1/messages` and `/v1/messages/count_tokens` itself, including `?beta=true` on inference. OpenAI-compatible clients, including Chat Completions and the Responses API, use the `/v1` base. `Authorization`, `x-api-key`, `anthropic-beta`, and `anthropic-version` are forwarded as opaque bytes and are not logged. A streamed `text/event-stream` reply is restored as it arrives. `HEAD /api/hello` is not a `/v1` path, so the proxy answers 404; Claude Code treats that probe as optional.

| Client path | Upstream |
| --- | --- |
| `POST /v1/messages`, `POST /v1/messages/count_tokens` | `https://api.anthropic.com` |
| `POST /v1/chat/completions`, `POST /v1/responses`, other `/v1/*` | `https://api.openai.com` |
| `POST /v1beta/models/{model}:generateContent`, `:streamGenerateContent`, `:countTokens`, and the same methods under `/v1/models/{model}:` | `https://generativelanguage.googleapis.com` |
| `POST /v1internal:generateContent`, `:streamGenerateContent`, `:countTokens`, `loadCodeAssist`, `onboardUser` | `https://cloudcode-pa.googleapis.com` |

Override the upstream origin with `--openai-base`, `--anthropic-base`, `--gemini-base`, or `--gemini-code-assist-base`. None of those values includes `/v1`, `/v1beta`, or `/v1internal`. `GET /health` returns `{"status":"ok","pid":<pid>,"state":"<resolved SYMVEIL_STATE>"}`. `scripts/symveil-up` starts the client only when that pid and state are the proxy it just started. A busy port, or any other listener, makes it exit non-zero and it does not start the client. The message names the holding pid, its state directory, the session age when `$SYMVEIL_STATE/session.json` matches that pid, the paired client's pid and tty, and a tmux pane when `tmux list-panes` can see that tty. It prints the next step: switch to that pane and type `/exit`, `symveil-up --stop` for the holder's state directory, or `symveil-up --takeover`. The proxy this attempt just started is stopped. `--stop` sends SIGTERM to the recorded client, waits about 10 seconds, then SIGTERM to the proxy, and checks that the port is free. A pid is signalled only when it belongs to the same user and its command line is still a symveil proxy, a claude client, or a symveil-up wrapper. `--force` is what sends SIGKILL. A listener that is not a symveil proxy is reported and not signalled. `--takeover` stops that symveil session and then starts; a terminal asks for `y`, and without a terminal it refuses unless `--yes` is set. `session.json` is mode `0600`. It records the wrapper pid, proxy pid, client pid, client tty, port, start time, and state directory, and it is removed on exit. A record whose pids are dead is ignored and replaced. It does not contain keywords, vault entries, request text, or the launch token. SIGHUP on the wrapper stops the proxy, so a dropped session does not leave the port held. Each proxy also writes `$SYMVEIL_STATE/launch.token` (mode `0600`) before it listens. Model routes require that token in the `x-symveil-launch` header, or as a `/t/<token>` path prefix. `/health` stays open. The token is not forwarded upstream and is not logged. A client left over from an earlier launch is refused with 403. The message names the cause and does not include the token.

Gemini CLI and agy append the path themselves. Point either client at the proxy origin, with no version suffix:

```bash
# API key mode, including agy (`~/.gemini/antigravity-cli/settings.json` has `"modelProvider": "gemini"`)
export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8787
# Login with Google. Gemini CLI calls ${CODE_ASSIST_ENDPOINT}/v1internal:streamGenerateContent
export CODE_ASSIST_ENDPOINT=http://127.0.0.1:8787
```

`x-goog-api-key`, `Authorization`, and a `key` query parameter are forwarded as opaque bytes and are not logged. Thought text is redacted unless a `thoughtSignature` is present. The signature bytes are copied unchanged. Text beside a signature is not rewritten; a secret or a learned symbol there refuses the request. A field the Gemini walk does not recognise refuses the request before it is forwarded. A JSON key that is a builtin secret refuses the request. `streamGenerateContent` is restored as SSE (`alt=sse`) and as a JSON array, including a placeholder split across chunks. `scripts/symveil-up` prints these two variable names and the proxy origin while the proxy is up. The proxy does not sandbox the model. It masks configured terms in the request that leaves this machine.

## Watch

`symveil watch` prints each upstream request after redaction: provider, host, path, model, byte count, redaction count, and the forwarded body with `@@sv:…@@` placeholders highlighted. A running tally counts proxied and refused requests. Refusals withhold the body.

The proxy binds `$SYMVEIL_STATE/watch.sock` with mode `0600`. The socket carries only the post-redaction bytes, and only while `symveil watch` is connected. With no watcher the proxy does not copy the body. A slow watcher fills a short queue; further frames are dropped and the request is still forwarded. The socket is local. It does not open a network port.

```bash
export SYMVEIL_STATE=/tmp/symveil-watch
symveil watch
```

`symveil watch` prints the state directory it resolved, then the pid and state directory of the proxy attached to that socket. If `SYMVEIL_STATE` is set and the socket belongs to a different directory, it exits and does not print request frames.

`--bypass-alarm` on `symveil proxy`, or `scripts/symveil-up --bypass-alarm`, watches the process tree of the client this launch started (`--client-root`). `scripts/symveil-up` passes its own pid, which becomes the client after exec. A TCP connection from that tree to a port other than the proxy is printed on stderr and in `symveil watch`, with the remote host and port. Loopback addresses are not reported. Other `claude`, `gemini`, and `agy` processes on the machine are not this session. Without a client root the detector reports nothing. That is a detector. It does not close the connection. SymVeil does not sandbox the client.

Claude Code still opens its own connections for telemetry, error reports, and auto-updates unless you opt out. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` set to any non-empty value disables that nonessential traffic (setting it to `0` still disables it; unset it to allow the traffic again). `DISABLE_TELEMETRY` and `DISABLE_ERROR_REPORTING` are the narrower switches, and any non-empty value opts out. SymVeil does not set them. `scripts/symveil-up` prints the hint. The variable list is at <https://code.claude.com/docs/en/env-vars>. What the traffic contains is at <https://code.claude.com/docs/en/data-usage>.

## Upstream TLS

The proxy's upstream client is reqwest with rustls and the aws-lc-rs provider. The first key-exchange group offered to `api.anthropic.com` and `api.openai.com` is the hybrid `X25519MLKEM768`. Classical `X25519`, `secp256r1`, and `secp384r1` remain when a server does not select the hybrid. Certificate checks use the Mozilla root set compiled into the binary, the same roots the previous rustls client used. Invalid certificates and hostnames are rejected.

## Launch scripts

`scripts/symveil-claude` and `scripts/symveil-grok` start the client only after `GET /health` on the local proxy returns `{"status":"ok"}`. If that check fails, or `curl` cannot read the URL, the script exits and does not start the client. The scripts do not print API keys or tokens.

The origin defaults to `http://127.0.0.1:8787`. `SYMVEIL_HOST` and `SYMVEIL_PORT` change the host and port. `SYMVEIL_PROXY` sets the origin in one value. It has no `/v1` suffix.

```bash
scripts/symveil-claude
scripts/symveil-grok -p "Explain this repo."
SYMVEIL_PORT=8790 scripts/symveil-claude
```

`scripts/symveil-claude` is the subscription launch path for the real project. It unsets `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` for that process, so a shell key cannot replace the claude.ai login. In `claude -p`, a set `ANTHROPIC_API_KEY` is always used. It sets `ANTHROPIC_BASE_URL` to the proxy origin with no `/v1` suffix, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, `DISABLE_AUTOUPDATER=1`, `ENABLE_CLAUDEAI_MCP_SERVERS=false`, `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1`, and `CLAUDE_CODE_DISABLE_ARTIFACT=1`. It passes `--strict-mcp-config` and a one-session `--settings` file whose `env.ANTHROPIC_BASE_URL` is the proxy origin. Extra arguments are forwarded to `claude`. It does not print the login or a key. Before starting, it prints the names of the environment variables it hands to `claude` and `ANTHROPIC_BASE_URL=set proxy-match=yes`, and it exits if that variable is not the proxy origin. A settings file that sets `env.ANTHROPIC_BASE_URL`, `env.ANTHROPIC_API_KEY`, `env.ANTHROPIC_AUTH_TOKEN`, `apiKeyHelper`, or `CLAUDE_CODE_USE_*` also makes it exit. The report names the file and the key, not the value. A set `CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY`, or `CLAUDE_CODE_USE_ANTHROPIC_AWS` in the process environment does the same.

Confirm the billing source inside Claude Code with `/status`. The Status tab should show `Anthropic base URL` as the proxy, and `Login method` as the claude.ai account. A line naming `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, or an `apiKeyHelper` means the subscription is not the credential. An `apiKeyHelper` in settings is not cleared by the script.

Unified Grok 2.0.6 is not this path. Its subscription model calls do not go through the local proxy. See [Grok Build](#grok-build).

`scripts/symveil-grok` is the launch path. On a non-unified grok it sets `GROK_CLI_CHAT_PROXY_BASE_URL` to `<origin>/t/<launch-token>/v1`, `GROK_MODELS_LIST_URL` to that plus `/models`, and `GROK_REQUEST_COMPRESSION=0`. It does not set `XAI_API_KEY`. Extra arguments are forwarded to `grok`. Compression stays off in the client so a coding the proxy does not know is not sent. The proxy still accepts `zstd`, `gzip`, `deflate`, and `br` when a request uses them. See [Compressed bodies](#compressed-bodies).

Unified grok (`grok --version` starts with `grok 2.` or contains `[unified]`) does not send subscription model calls to that URL. The script exits before starting grok unless `XAI_API_KEY` is already set. With the key set it also sets `GROK_AGENT_HOST_MODEL_ENDPOINT` to `<origin>/v1` and takes the model id from `GROK_AGENT_HOST_INITIAL_MODEL` or `GROK_DEFAULT_MODEL`. That path is API-key billing. The script does not print the key.

Claude Code and Grok Build include the machine hostname and home-directory paths in the request. This build masks a hostname when it is under `internal_domains`. It masks a path only where a configured term or person token appears. A machine name and a home path can still reach upstream.

SymVeil redacts traffic that goes through the proxy. The agent can still read files and run tools on the machine.

## Compressed bodies

A request may arrive with `Content-Encoding` set to `zstd`, `gzip`, `deflate`, or `br` (one coding, any case). SymVeil decompresses it, with a decoded-size cap of 32 MiB, the same cap as the raw body, then runs the usual redaction and binary-block handling on the decoded bytes. A zstd frame that asks for a window larger than 32 MiB is refused. `deflate` is the zlib wrapper from RFC 1950.

The upstream request is the redacted plaintext. `Content-Encoding` is removed and `Content-Length` is the length of that body. The plaintext is what the upstream parser sees. A second compression step would be another place for the body and the header to disagree.

`identity`, a missing header, and an empty body stay as they are. Any other coding, more than one coding, a parameter on the coding, a decode error, or a decoded body over 32 MiB is refused. Nothing is sent upstream. The client gets HTTP 415 (unsupported or stacked coding), 400 (decode error), or 413 (over the cap). The body is a SymVeil error (`type` is `symveil_error`). The audit log gets one `refuse` line with the reason, the status, and a short coding token. It does not get the body.

`Accept-Encoding` is not forwarded, and the HTTP client is built without transparent gzip, brotli, or zstd. A normal upstream reply is uncompressed, and placeholders in that plaintext are restored, including a streamed server-sent event. If a response still carries a `Content-Encoding` other than `identity` (including a coding this proxy knows how to decode, more than one coding, or a header that is not text), SymVeil returns 502 and does not forward the body. Compressed SSE and JSON are not decompressed on the way back: placeholders inside those bytes would stay placeholders. The closed failure is to drop the body. The audit line uses `"refusal":"compressed-response"`.

## Claude Code

A live Claude Code 2.1.333 run on a claude.ai login printed `ok` and exited 0. The smoke summary reported no `method=path=status` lines. That summary is not reliable on a host that does not set `NO_COLOR`: tracing writes `method` and `path` with color codes between the name and `=`, and the grep looks for the plain form. The launcher did export `ANTHROPIC_BASE_URL`. There is no `env -i`. The smoke now sets `NO_COLOR=1` for the proxy and strips those color codes before it counts. A kept `proxy.out` from the earlier run should be checked with `grep -a proxied`; a match means the call did go through and the summary missed it. If that file has no `proxied` line, the 2.1.333 subscription client answered without using the base URL, which the current docs still say it does. The smoke prints the variable names it handed to `claude` and says which case the new log shows.

The docs' description of that path, which this host did not follow: with `ANTHROPIC_BASE_URL` set and no gateway credential, a saved claude.ai login stays the credential and model requests go to that base URL with `Authorization: Bearer` holding the OAuth token. `anthropic-beta` includes the OAuth capability the upstream requires; stripping it fails those requests with 401. `anthropic-version` is `2023-06-01`.

On `/v1/messages`, `/v1/messages/count_tokens`, `/v1/responses`, and chat completions, free text is rewritten: system and `instructions` text, message text, tool and function descriptions, tool-call input strings, tool-result text, document or image source text, and schema `description`, `title`, and `$comment` strings. `thinking.type`, `model`, roles, types, tool names and ids, schema property names, types, `enum`, and `required` stay byte for byte, including when a learned symbol matches them. A builtin secret that is the entire value refuses. Thinking text, reasoning summaries, metadata values, MCP `command`, `args`, and `env`, and unrecognized config objects are not rewritten; a secret or a learned symbol in one of them refuses the request. A string or number that is not one of those fields is still scanned, so a secret sitting beside the body does not go upstream. A placeholder in `tools[].name` is rejected by Anthropic (`tools.0.custom.name` must match `^[A-Za-z0-9_-]{1,128}$`).

The docs assign these requests to that base URL: the main turn, a subagent turn (`x-claude-code-agent-id`), compaction (`x-claude-code-request-class: compaction`), and auxiliary calls such as session titles, classifiers, and summaries (`auxiliary`). Whether the 2.1.333 run sent the main turn there is not settled until the kept `proxy.out` is searched for `proxied` with color codes ignored. On a subscription login the background model is the main model. The Haiku background default applies when an Anthropic Console key is the credential, which this launcher unsets. `POST /v1/messages/count_tokens` uses the same base. If that path is absent, Claude Code estimates tokens locally. Gateway model discovery (`GET /v1/models`) is off unless `CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY` is set. The launcher unsets it, because this proxy would send `/v1/models` to the OpenAI upstream.

The proxy copies those headers and the OAuth `anthropic-beta` value unchanged. It does not log them. Streaming responses with `Content-Type: text/event-stream` are read event by event and placeholders are restored.

Traffic that does not follow `ANTHROPIC_BASE_URL`:

| What | Where it goes | How the launcher stops it |
| --- | --- | --- |
| Auto-updates, release notes, PR status checks | Anthropic download and status hosts | `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `DISABLE_AUTOUPDATER=1`. `claude update` still works. `DISABLE_UPDATES=1` blocks that too |
| Telemetry, including Statsig-style feature flags | `api.anthropic.com` and Datadog intake | the nonessential switch and `DISABLE_TELEMETRY=1`. Any non-empty value, including `0`, opts out |
| Error reporting | Datadog browser intake, on by default for a direct Pro/Max/Ultra login | the nonessential switch and `DISABLE_ERROR_REPORTING=1` |
| claude.ai MCP connectors | `mcp-proxy.anthropic.com` | `ENABLE_CLAUDEAI_MCP_SERVERS=false` and `--strict-mcp-config` |
| Official plugin marketplace auto-install | the marketplace host | `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1`. The nonessential switch does not cover this |
| Artifact publishing | claude.ai | `CLAUDE_CODE_DISABLE_ARTIFACT=1` |
| Fast-mode availability check | `api.anthropic.com`, not the base URL | the nonessential switch |
| WebFetch domain safety check | `api.anthropic.com` | not covered by the nonessential switch. Set `skipWebFetchPreflight: true` in settings, or `CLAUDE_CODE_DISABLE_WEB_FETCH=1` to remove the tool. The smoke run passes `--tools ""` |
| WebSearch | the model call still posts to the base URL; Anthropic runs the search | the smoke run disables tools. A real session that allows WebSearch sends the prompt through the proxy and the search runs at Anthropic |
| Other MCP servers you configure | that server's URL | `--strict-mcp-config` skips configured servers unless you pass `--mcp-config` |
| OAuth refresh and sign-in | `platform.claude.com`, `claude.com`, `claude.ai` | not model traffic. The launcher does not intercept it |
| Remote Control | disabled when the base URL is not `api.anthropic.com` | nothing to set |

`scripts/claude-smoke.sh` is synthetic and local. Run it from a directory that is not a git checkout. It makes its own temp directory, records `claude --version`, and runs `claude -p` with an empty `--tools` list, `--disallowed-tools mcp__*`, `--permission-mode dontAsk`, `--permission-prompts none`, and `--max-turns 1`. It does not pass `--dangerously-skip-permissions` or `--bare` (`--bare` does not read the OAuth login). Stdin is `/dev/null`. The limit is 120 seconds (`CLAUDE_SMOKE_TIMEOUT`). `symveil-capture` sits in front of `https://api.anthropic.com`. A model call is HTTP 200 on `POST /v1/messages`. Zero `/v1/` requests exit with `claude did not use the proxy`. On failure it keeps filtered logs in `$XDG_STATE_HOME/symveil/claude-smoke-last/` (or `~/.local/state/symveil/claude-smoke-last/`), including `claude.version`, `claude.status`, and `claude.out`. `symveil-capture` is not built by this tree.

```bash
cd /tmp
/path/to/symveil/scripts/claude-smoke.sh
```

`contrib/claude-smoke-notify.sh` appends `pass` or `fail exit=N` to `$XDG_STATE_HOME/symveil/claude-smoke.log`. `contrib/symveil-claude-smoke.path` starts that when the claude binary changes, and `contrib/symveil-claude-smoke.timer` starts it weekly. Both are user units. Nothing in CI enables them. Edit `PathChanged` to the path from `command -v claude`, substitute `@ROOT@` in the service file, then `systemctl --user enable --now` the path unit and the timer.

```bash
./target/release/symveil proxy --port 8787 \
  --anthropic-base https://api.anthropic.com
scripts/symveil-claude
```

SymVeil redacts traffic that goes through the proxy. The agent can still read files and run tools on the machine.

## Grok Build

The default path is the Grok subscription, not API billing. `grok login` stores a session. The client sends that session as `Authorization: Bearer` (the sampler's `prepare_bearer` refreshes it) plus `x-grok-*` headers. SymVeil copies those headers, and `Cookie` if the client sends one. It does not log, store, or print the values. A model `api_key` or `env_key` beats the session and selects API-key inference.

Checked with Grok Build 1.0.52 (`grok`) and a local mock upstream that recorded every request and returned a streaming reply, including a `run_terminal_command` tool call. That check was against the mock. It was not a logged-in call to `https://cli-chat-proxy.grok.com`, and it was not run against `https://api.x.ai` except for the live `include` rejection noted below.

Two public builds share the commit `945b2101f8a1` and must not be treated as one tree.

| Build | `grok --version` | Where model calls go | Local HTTP proxy |
| --- | --- | --- | --- |
| Older grok-build snapshot `2bdd1d6` (2026-09-29), and the non-unified npm binary `grok 1.0.97 (945b2101f8a1)` | does not say `[unified]` | `GROK_CLI_CHAT_PROXY_BASE_URL`, default `https://cli-chat-proxy.grok.com/v1`. Session auth is `Authorization: Bearer` plus `x-grok-*`. API-key auth uses `GROK_XAI_API_BASE_URL`, default `https://api.x.ai/v1`. | Yes. Chat, the default title model, and `GET {base}/models` follow that base. `grok -p` posts `{base}/responses`. |
| Unified CLI `2.0.6` | `grok 2.0.6 (945b2101f8a1, public 1.0.97) [unified]` | The agent-host daemon (`xai-grok-agent-host.cjs` under the embedded Node runtime) calls Cursor's servers at `https://api2.cursor.sh`. `--model-endpoint` / `GROK_AGENT_HOST_MODEL_ENDPOINT` is the HTTP base the daemon calls instead. | No, not on the subscription login. `GROK_CLI_CHAT_PROXY_BASE_URL` did not produce a local request. `GROK_AGENT_HOST_MODEL_ENDPOINT` did (`GET /v1/models`), then the process stopped: the stored login is not presented to a model endpoint. A key (`GROK_AGENT_HOST_MODEL_ENDPOINT_KEY` or `XAI_API_KEY` for the xAI gateway) or a key helper is required. `CURSOR_BACKEND_URL` can retarget the login-carrying backend only when it is `https`, and that transport is not this proxy's `/v1` JSON. |

`--hosted-mcp-routing` is a daemon capability flag. It is not the model URL. `--admission` is not a flag. `local-admission` is a subcommand. Node's `--use-env-proxy` makes the daemon honor `HTTPS_PROXY`; that tunnels TLS to Cursor and does not give SymVeil the body.

`-p` exists on the unified binary: one prompt, the reply on stdout, then exit. The smoke flags `--trust`, `--no-auto-update`, `--no-ask-user`, `--no-wait-for-background`, `--permission-mode`, `--max-turns`, and `--tools` are accepted. An unknown flag exits 2 and writes the error on stderr, so an empty `grok.err` is not an unknown flag.

The unified check was `grok --help` and an unsigned-in run of the public `2.0.6` binary against a loopback listener. It was not a signed-in call. The older snapshot was read from source. A logged-in 1.0.52 binary was not re-checked here.

`responses` and `chat_completions` follow `--openai-base`. `messages` follows `--anthropic-base`. `GET /v1/models` follows `--openai-base`. Origins have no trailing `/v1`. On the non-unified build the launch script sets `GROK_CLI_CHAT_PROXY_BASE_URL` to `<origin>/t/<launch-token>/v1`, and grok appends `/responses` onto that base. The proxy checks the token, strips `/t/<launch-token>`, sees `/v1/responses`, and joins that to `https://cli-chat-proxy.grok.com`. The token is not forwarded.

```bash
./target/release/symveil proxy --port 8787 \
  --openai-base https://cli-chat-proxy.grok.com
scripts/symveil-grok -p "Explain this repo."
```

No `XAI_API_KEY`, and no `[model]` `base_url`, for that setup. `grok login` has to have been done already. SymVeil redacts the body and restores the reply. It does not sandbox the agent.

Delete a leftover API-model pointer before this path. In `~/.grok/config.toml`, remove `session_summary = "symveil-grok"`, `default = "symveil-grok"`, and the `[model.symveil-grok]` table. Grok still starts that id (`--model-id symveil-grok`) when `session_summary` names it, including after the table is gone. Built-in models such as `grok-4.6` do not need a `[model]` table. `scripts/grok-smoke.sh` reads only those two keys and the `[model.*]` headers. It exits if either key names a model that is not defined there and is not a built-in `grok-*` id. It does not read `~/.grok/auth.json` or any other key.

`include` on `POST /v1/responses`:

| Entry | `cli-chat-proxy.grok.com` | `api.x.ai` |
| --- | --- | --- |
| `reasoning.encrypted_content` | forwarded | removed |
| `output.encrypted_content` | forwarded | removed |
| any other `include` entry | forwarded | forwarded |
| a reasoning item's `encrypted_content` | forwarded | forwarded |
| `stream_tool_calls` | forwarded | forwarded |

The removal runs only when the configured upstream host is `api.x.ai`. A live call to `https://api.x.ai/v1/responses` returned `400 Argument not supported: "reasoning.encrypted_content" in "include" field`. `output.encrypted_content` is the same error shape. The subscription host accepts `reasoning.encrypted_content`, so that upstream is left unchanged. Message text is not rewritten except by redaction. Other hosts, including a loopback mock, are left unchanged.

### API billing alternative

`https://api.x.ai` bills the API. Use it only when you want that, and expect the `include` rows above.

```bash
./target/release/symveil proxy --port 8787 \
  --openai-base https://api.x.ai
```

```toml
[models]
default = "symveil-grok"

[model.symveil-grok]
model = "grok-4.7"
base_url = "http://127.0.0.1:8787/v1"
name = "Grok 4.7 via SymVeil"
env_key = "XAI_API_KEY"
api_backend = "responses"
context_window = 128000
supports_backend_search = false
```

`env_key` selects API-key auth, which uses `https://api.x.ai/v1` unless `GROK_XAI_API_BASE_URL` or the model's `base_url` says otherwise. A custom `base_url` does not by itself move session titles. Titles follow the title model's own base. On a non-unified subscription path that base is `GROK_CLI_CHAT_PROXY_BASE_URL`. On this API model, set `session_summary` to the same model if the title should use its `base_url`. On the unified build the same API-key path is `GROK_AGENT_HOST_MODEL_ENDPOINT` plus `GROK_DEFAULT_MODEL`. `scripts/symveil-grok` sets the endpoint when `XAI_API_KEY` is already in the environment.

```bash
export GROK_XAI_API_BASE_URL=http://127.0.0.1:8787/v1
grok -p "Explain this repo." -m grok-4.7
```

That form was checked against a mock: `POST /v1/responses` for `grok-4.7` went through SymVeil, and `GET /v1/models` used the same base. `GROK_MODELS_BASE_URL=http://127.0.0.1:8787/v1` made `grok models` read `{base}/models` through SymVeil. The command listed the mock entries (`grok-4.7`, `mock-chat`) and the custom models from `config.toml`. The list body is the upstream JSON. The mock received `Authorization: Bearer`. The stand-in key was not printed. `messages` was checked against the mock only, with `anthropic-version: 2023-06-01`.

On the recorded requests, the AWS example key, a `password = "…"` assignment, `db.payments.corp`, and `10.8.8.8` arrived as `@@sv:…@@` placeholders. After Grok ran the restored tool and read a file, the GitHub PAT in that file was a placeholder on the next request. The code identifier `aurora_rcc_enable_pll` was still in the body. This build masks secrets, addresses, and internal hostnames. The local audit log omits secret values and stores the original IP and hostname. It does not store the API key.

Streamed text and tool-call arguments came back with the AWS key restored. Grok ran `run_terminal_command`, and the shell printed that key.

Server-side tools (web search, code interpreter, and the other hosted Responses tools) were not part of the run: web search was disabled, and `supports_backend_search` was false. Those tools run on xAI when the real API is used.

### Smoke

`scripts/grok-smoke.sh` is synthetic and local. Run it from a directory that is not a git checkout. It makes its own temp directory, refuses to stay anywhere else, and does not point grok at a project. The default uses the existing `grok login` and unsets `XAI_API_KEY` for that process. `--api` is the billed path and requires `XAI_API_KEY` already in the environment. The script never prints the key or the login token.

On a non-unified grok the subscription run puts `symveil-capture` between the proxy and `https://cli-chat-proxy.grok.com`, then checks that grok printed a reply, that a model call returned HTTP 200, and that the capture scan says both canary values are masked. A model call is `POST /v1/responses`, `POST /v1/chat/completions`, or `POST /v1/messages`. The older tree posts `{GROK_CLI_CHAT_PROXY_BASE_URL}/responses` for the built-in models and for the direct session-title client. The script records `grok --version`. If that output is the unified build, the subscription run stops before starting grok and says the session cannot be routed through this proxy. The closest option it names is `--api` with `XAI_API_KEY` and `GROK_DEFAULT_MODEL`. The script also passes `--trust`, `--permission-mode dontAsk`, `--no-auto-update`, `--no-ask-user`, `--max-turns 1`, and an empty `--tools` allowlist, and it does not pass `--yolo`. Any 4xx or 5xx exits non-zero. Zero requests at the proxy exits with `grok did not use the proxy`. `symveil-capture` is not built by this tree. Point `SYMVEIL_CAPTURE` at that binary, or put it on `PATH`. `--api` connects the proxy straight to `https://api.x.ai` so the `include` normalization sees that host, and it does not record bodies.

Progress lines go to stderr, including the version line. `grok` is limited to 120 seconds (`GROK_SMOKE_TIMEOUT` overrides that), with stdin from `/dev/null`. On a failure the script prints method, path, and status only, and copies filtered logs to `$XDG_STATE_HOME/symveil/grok-smoke-last/` (or `~/.local/state/symveil/grok-smoke-last/`), mode `0700`. The copy includes `grok.version`, `grok.status` (the exit code, or `not-run`), and `grok.out` (grok's stdout). Lines that look like authorization, cookies, or the canary prefixes are dropped before the copy. The request line is the proxy's `proxied` event on stdout, `method=POST path=/v1/responses ... status=200`. The listening banner is on stderr. The script reads both. It sets `RUST_LOG=symveil=info,symveil_core=info`.

```bash
cd /tmp
/path/to/symveil/scripts/grok-smoke.sh
/path/to/symveil/scripts/grok-smoke.sh --api
```

`contrib/grok-smoke-notify.sh` appends `pass` or `fail exit=N` to `$XDG_STATE_HOME/symveil/grok-smoke.log` (or `~/.local/state/symveil/`) and calls `notify-send` on failure. The log line has no reply and no token. `contrib/symveil-grok-smoke.path` starts that when the grok binary changes, and `contrib/symveil-grok-smoke.timer` starts it weekly. The Claude units are `contrib/symveil-claude-smoke.path` and `contrib/symveil-claude-smoke.timer`, watching the claude binary and appending to `claude-smoke.log`. All of them are user units. Nothing in CI enables them. Edit `PathChanged` to the path from `command -v grok` or `command -v claude`, substitute `@ROOT@` in the service file, then `systemctl --user enable --now` the path unit and the timer.

## Configuration

`.symveil.toml` is read from the working repository, or the nearest file above it.

```toml
[proxy]
listen = "127.0.0.1"
port = 8787
openai_base = "https://api.openai.com"
anthropic_base = "https://api.anthropic.com"
timeout_secs = 900
audit_log = ".symveil/audit.jsonl"
# Leave this false. True buffers lines and a crash can lose the last ones.
audit_buffered = false
vault = ".symveil/vault.json"

[binary]
mode = "block"

[redact]
# enforce (default) honors each action. observe treats every match as warn.
mode = "enforce"
# Redact every assignment value in dotenv-shaped text. On by default.
dotenv = true
# Mask usernames in home paths and the local username. On by default.
home_paths = true
internal_domains = ["corp", "internal", "lan"]

# Optional default for a whole category. Omitted categories use redact.
[redact.category]
secret = "redact"
ip = "redact"
hostname = "redact"

# Optional action for one builtin detector. This overrides [redact.category].
[redact.builtin]
private-key = "block"

[[redact.secrets]]
name = "acme-factory-token"
regex = '\bacme_live_[A-Za-z0-9]{16,}\b'
action = "warn"

[redact.names]
terms = ["Exempla", "Tundrahorn", "TDH"]
people = ["Ren Testdotter"]
```

`action` is `redact`, `warn`, or `block`. Leave it out to redact. An explicit action on a `[[redact.secrets]]` rule applies to that rule. It does not change a builtin detector. Startup fails if a custom rule's name matches a builtin detector name, and the error names the rule and tells you to rename it. Change a builtin's action in `[redact.builtin]`. A `block` match blocks the request even when a wider `warn` or `redact` span covers the same bytes. `mode = "observe"` forces warn for every match, including rules set to block, so a repo can be tried before anything is masked or refused.

Builtin detector names: `aws-access-key-id`, `github-pat`, `github-fine-grained-pat`, `slack-token`, `google-api-key`, `stripe-live-secret`, `openai-api-key`, `anthropic-api-key`, `jwt`, `url-password`, `private-key`, `generic-api-key`, `env-assignment`, `env-quoted-assignment`, `dotenv-assignment`, `gitlab-pat`, `azure-account-key`, `repr-env-assignment`, `shell-password`, `split-string-literal`, `split-aws-key`, `aws-secret-access-key`, `home-path`, `local-username`, `base64-secret`, `ipv4`, `ipv6`, `internal-hostname`. Category names: `secret`, `ip`, `hostname`. An unknown action, mode, category, or builtin name fails at startup and names the values that are accepted.

`block` responds with HTTP 400 and does not contact upstream. The response sets `x-should-retry: false`. `POST /v1/messages` returns an Anthropic error object: `type` is `error`, `error.type` is `invalid_request_error`, and the same sentence is repeated in the top-level `message` and in `error.message`. Other `/v1/*` routes return an OpenAI error object: `error.type` is `invalid_request_error` and `error.code` is `symveil_blocked`. The sentence names the rule and the length. It does not include the matched secret.

The official OpenAI and Anthropic Python SDKs, and the Anthropic TypeScript SDK, retry 408, 409, 429, and 5xx. They do not retry 400 unless `x-should-retry` is `true`. The OpenAI Node SDK reads `error.message`. The Anthropic TypeScript SDK uses the top-level `message` as the exception text and `error.message` as `apiMessage`. This repository was not run against Claude Code or those SDK processes.

`warn` leaves the match in the upstream body. The proxy logs `forwarded a match unchanged` with the rule, category, and length. The audit line uses `"action":"warn"` and, for a secret or a personal-data value, omits both the value and a placeholder. Addresses and hostnames are still stored, as they were for redaction. `redact` still writes the placeholder and restores it on the way back.

Email addresses are always masked. Phone numbers and Swedish identity numbers stay off until `[redact.pii]` sets `phone` or `personnummer`. See [Optional personal data](#optional-personal-data).

The vault and the audit log are not written into the project. `SYMVEIL_STATE` is the directory for them. The default names `.symveil/vault.json` and `.symveil/audit.jsonl` become `$SYMVEIL_STATE/vault.json` and `$SYMVEIL_STATE/audit.jsonl`. An absolute `vault` or `audit_log` path is used as written. With `SYMVEIL_STATE` unset, a relative path is still joined to `--repo`, and `symveil proxy` then refuses to start if that file is inside the project. The same check refuses a path inside the working directory when that directory is the project. A working directory that only contains the project is not itself forbidden, so a state directory under `$HOME` still works when `--repo` points at a subdirectory. The error names the path and does not create the file. `scripts/symveil-up` also refuses when the state directory is inside the working directory. `symveil check` reports the path it would use and does not create the files.

The vault is the reverse map, including secrets and, when those rules are on, personal-data values. SymVeil encrypts it with AES-256-GCM. The key is stored in the OS keychain (macOS Keychain, Linux Secret Service, or Windows Credential Manager), under the service name `symveil` and an account named from a random id in the vault header, so moving the file does not lose the key. A current vault file has that `id` in the JSON header. Stop the proxy, then move a stray project copy into the state directory:

```bash
mv <project>/.symveil/vault.json "$SYMVEIL_STATE/vault.json"
if [ -f <project>/.symveil/vault.key ]; then
  mv <project>/.symveil/vault.key "$SYMVEIL_STATE/vault.key"
fi
mv <project>/.symveil/audit.jsonl "$SYMVEIL_STATE/audit.jsonl"
```

`symveil vault list` prints one line per stored entry: an index, the category, the rule, the length in characters, and whether the rule is a learned rule. `--json` prints those same fields. It does not print the value, the placeholder, or a hash of the value. `--state DIR` chooses the state directory and overrides `SYMVEIL_STATE`.

A stale vault entry can match inside a later request and refuse the whole call. `metadata.user_id` and each `context_management` edit `type` are checked as formats. A stored term inside a well-formed value does not refuse the request. A keyword or a builtin secret in those fields still refuses, and a stored term in any other shape still refuses. Every other field is unchanged. To drop the stored terms, start again with a new `SYMVEIL_STATE` that contains only `keywords.txt`.

`vault.key` is only there when no keychain could be opened. It is the key file, so it has to move with `vault.json`. `audit.jsonl` is not encrypted and is not tied to the vault key; the proxy appends to it. To see that a file has an `id` without printing the vault, `python3 -c 'import json,sys; print("id" in json.load(open(sys.argv[1])))' <project>/.symveil/vault.json` prints `True` or `False`. A vault with no `id` is an older file whose keychain account is a hash of the path it was opened at. Moving that file first looks up the wrong account. Open it once at the old path with a build that still allows a vault inside the project, so the key is copied onto a new id, and then move it.

A vault whose account was still a hash of the path is migrated the next time it is opened at that path. An existing `vault.key` is moved into that keychain on open and then removed. When no keychain can be opened, SymVeil falls back to `vault.key` beside the vault (mode `0600`; the directory is `0700` when SymVeil creates it) and prints a warning that a copy of the directory can decrypt the vault. A locked keychain is not that fallback: startup fails and leaves the vault unchanged. The audit log does not contain secret values or personal-data values. It is mode `0600` and is not encrypted. `audit_buffered` defaults to false: each line is flushed before the proxy continues, so a crash keeps the lines already written. Set it to true to leave lines in the process buffer until the proxy exits. A crash can then lose the last lines still in that buffer. A clean shutdown writes them. `symveil check` prints that trade-off when the setting is on. Encryption does not hide the vault from a process running as the same user, or from root. Do not copy the state directory off the machine. Details: [docs/design/vault-at-rest.md](docs/design/vault-at-rest.md).

## Binary content

An agent that reads a PNG or a PDF does not send the file as text. Claude Code sends an Anthropic `image` or `document` block whose `source.data` is base64. OpenAI-style clients send `image_url` (often a `data:` URL), `input_image`, `input_file`, or `file`. The same blocks show up nested in `tool_result` content, and in an OpenAI tool message. Text rules do not see the bytes inside those blocks, so a hostname or a name in a PNG `tEXt` chunk would leave as part of the image.

By default SymVeil replaces each of those blocks with a text block and forwards the rest of the JSON unchanged:

```text
[symveil: image withheld, 1234 bytes]
```

`document` and `file` use those words in the same sentence. A Responses `input_image` or `input_file` becomes an `input_text` block so the request stays valid. The audit line records the kind, the length, and `"disposition":"withheld"`. It does not record the bytes. The proxy log counts them and does not print the payload.

```toml
[binary]
mode = "block"
```

`block` is the default when `[binary]` is missing. `pass` forwards the block unchanged, including a payload that contains a secret. `scan` decodes the base64 and withholds the block when a configured name, a learned vault term, or a detector matches the decoded bytes, read as ASCII, UTF-8, and UTF-16LE. If the base64 does not decode, or the block has no bytes to read (a `file_id` and nothing else), the block is withheld.

A remote `http` or `https` image URL is not fetched and is not replaced. The URL string is still scanned by the text rules, except in `pass` mode, which leaves the block untouched. A `data:` URL is inline content and is withheld. A document or file URL is withheld too.

An unknown `mode` fails at startup and names `block`, `pass`, and `scan`.

## Keyword list mode

A keyword file is a list you write yourself. It does not come from `symveil learn`. One term per line. A line that starts with `#` is a comment. `# ignore-case` is accepted. The proxy matches a keyword without regard to case either way: a different capitalization is enough for the model to write the configured term into signed thinking, and that thinking cannot be masked on the way back. A term matches a whole word. A term of five or more characters also matches at a `_` or camelCase edge (`qvark_init`, `getQvark`), after a short inflection (`qvarks`, `qvarking`), and across newlines between its letters. A term shorter than five characters stays a whole word, so `tool` does not match `tool_use`. A phrase matches that phrase, including the spaces. A keyword split across two adjacent text blocks is masked at the join. When two terms overlap, the longer one is replaced. Builtin secret detectors still run, and personal-data detectors run when `[redact.pii]` turns them on. Replacement happens only in the free-text fields above. The placeholder is restored in free-text response fields, including a streamed reply. Thinking text, signatures, citations, reasoning summaries, encrypted content, compaction blocks, and server-tool inputs are left as the upstream sent them, so a placeholder there stays a placeholder and is what the client sends on the next turn. A keyword or vault term in a field that is not redacted (a tool name, an enum, `mcp_servers`, metadata, thinking text) is refused locally. The error names the field path and not the term.

`drop_poisoned_thinking = true` is for a session that already has a term in signed thinking. The proxy then removes `thinking` blocks from older assistant turns. The drop uses the same check that refuses thinking text, so it covers every term that would refuse that field: keywords, vault terms, learned symbols, and secrets. The latest assistant turn is still refused: the API only allows that omission on earlier turns. Dropped thinking is not sent, so the model answers without it and can spend more output tokens. The default is off.

`learned = false` or `--no-learned` does not load `learned.toml`. Learned rules stay as they are when that switch is left off.

```toml
[redact]
keywords = "/home/you/.symveil-rcsos/keywords.txt"
keywords_ignore_case = false
learned = false
```

```text
# ignore-case
zephyrmarker
blue widget
```

```bash
symveil check --repo /path/to/project --no-learned --keywords ~/.symveil-rcsos/keywords.txt
symveil proxy --repo /path/to/project --no-learned --keywords ~/.symveil-rcsos/keywords.txt
```

`check` prints `keywords count=N` and `learned off`. It does not print the terms.

With learned rules off, a request is logged as a high-redaction warning only when the redactions are more than 5% of its token estimate and the body has at least 40 tokens. The line counts keyword hits, vault entries, and other detector hits. It does not name the terms. With learned rules on, the warning also fires above 500 redactions, and it still points at `common_words`.

## Keyword mode quickstart

Write the keyword file yourself, one term per line, in a directory that is not the project and not this repository. Build the release binary, then start from the project directory:

```bash
cargo build --release --locked
SYMVEIL_STATE="$HOME/.symveil-rcsos" scripts/symveil-up
```

`scripts/symveil-up` uses `SYMVEIL_STATE`, or one directory argument, and exports that path to the proxy. It requires `target/release/symveil`. It runs `symveil check --no-learned --keywords "$SYMVEIL_STATE/keywords.txt"` and exits if that file is missing, empty, or learned rules are not off. It starts the proxy in the background on `127.0.0.1:8787`. `--port N` or `SYMVEIL_PORT` selects another port (`--port` wins). The proxy writes `$SYMVEIL_STATE/vault.json` and `$SYMVEIL_STATE/audit.jsonl`, and the script appends the proxy log to `$SYMVEIL_STATE/proxy.log`. A missing `vault.json` does not turn keywords off: the proxy creates an empty vault, loads the keyword file, and the log names the keyword count. It does not print the terms. That log is the count lines (method, path, status, redactions), not request bodies. A proxied line looks like `INFO proxied method=POST path=/v1/messages redactions=64 binaries=0 streaming=true status=200 request_encoding="identity"`. Before the client starts, `GET /health` must report the pid of the process just started and the same resolved state directory. The script then prints that pid, the port, and `$SYMVEIL_STATE/watch.sock`. If the port is already in use, or the listener is some other process, the script exits non-zero and does not start the client. It then runs `scripts/symveil-claude --disallowed-tools "WebFetch,WebSearch"` in the current directory. When Claude exits, the proxy stops and one line prints the request count, the status counts, and the total redactions for this run only. The script refuses to run when the current directory is this repository, when the current directory is the state directory, or when the state directory is inside the current directory.

Claude Code 2.1.333 server-side auto-mode review sends action verdicts in the response stream. Those verdicts are altered or dropped through the proxy, and auto mode then breaks. `scripts/symveil-up` sets `CLAUDE_CODE_AUTO_MODE_SERVER=0` when that variable is unset. Set it yourself if you want a different value; an explicit value, including empty, is left alone.

```bash
scripts/symveil-up "$HOME/.symveil-rcsos"
```

SymVeil redacts traffic that goes through the proxy. It does not sandbox the agent.

## Learning lists

`symveil learn <path>` scans a local directory and helps you write `[redact.names]`, extra secret and symbol rules, and allow entries. The directory is often a checkout on a VPN mount or a LAN share. To the command it is only a filesystem path.

The command does not call a model and does not open a network connection. It does not read `[proxy]` (`openai_base`, `anthropic_base`, `listen`) and it does not use those values. If the process environment has an LLM base URL or an HTTP proxy (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `GROK_XAI_API_BASE_URL`, `GROK_MODELS_BASE_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`, and the `SYMVEIL_*` endpoint variables listed in the error), the command exits before it scans. Unset them for that process. It still will not connect if they are set; it refuses so a shell that is pointed at an upstream is not the process that builds the list.

The scan is read-only. It does not create or edit files in the tree. Symlinks are not followed. `--follow-symlinks` still will not open a link that resolves outside the root. `.git` is always skipped. The same pass skips `target/`, `node_modules/`, `build/`, `dist/`, `vendor/`, `.venv/`, `venv/`, `__pycache__/`, and the other build-directory names in that list, whether or not the tree is a git checkout. Binaries and files over `--max-bytes` (default 1 MiB) are skipped. The report names the directories and extensions it skipped. `--include-skipped` reads those directories and the text inside the skipped extensions. It does not open `.git`. `.gitignore` is applied unless you pass `--no-gitignore`, and a tree with no `.gitignore` simply has nothing for that rule to match.

`--exclude <glob>` is repeatable. A pattern with no `/` matches a file or directory name in any directory. A pattern with `/` is relative to the scan root (`bsp/**` skips that layer and does not descend into it). `--include-skipped` does not undo `--exclude`.

While the files are scanned, progress goes to stderr: files done and the candidate total, bytes, elapsed time, an ETA when one can be estimated, and the current path with the tail kept when it is long. A terminal redraws that line in place, at most five times a second. A pipe gets a plain line every few seconds, plus a line at the start and at the end. The line is counts and paths, never file contents. `--quiet` turns the ticker off. `--progress` turns it on. The two flags together are an error. A file that takes more than about two seconds is named on stderr with its path, size, and time, and the report ends with the slowest of those files.

It asks for company, product, project, and people names first. Those are stored as redact decisions and also used to surface identifiers that contain them. A triage screen then lists counts: secrets, matches of the names you typed, hosts/emails/ips, names, and other identifiers. Each prompt has a one-line legend: `[r]edact  [k]eep  [s]kip  [a]ll-in-group  [?]help  [q]uit+save`. `?` explains what each choice writes into `learned.toml`. A group is decided together; `[d]rill` opens one candidate. `[v]` shows low-signal candidates that are hidden by default (seen once, or a code word). Secrets, emails, IPs, and hosts stay listed. The header is `Secrets 3/12 · overall 15/248 decided · 33 hidden low-signal`. Quit prints what will be written, then saves. A later run hides candidates you already decided. Skip does not count as a decision.

Secret values are masked in the terminal, inside the source line (`const KEY: &str = "AKIA…MPLE"; (len 20)`), with the category, length, an entropy hint, and `file:line`. Names, hosts, and other non-secrets are shown in full. `--reveal` prints secret values. Both modes are offline.

`--report` does not prompt. It writes the full masked report to a file and prints a short summary on stdout: the candidate total, a count for each category that occurred, files scanned and skipped, the slowest files, and the report path. The default file is `learn-report.txt` next to `--out`, or `~/.config/symveil/learn-report.txt` when `--out` is omitted. `--report-file` chooses another path. That path must not be inside the scanned tree. The file is mode `0600`, and secret values in it stay masked unless `--reveal` is set. `--full` (also `--report-full`) prints that same full report on stdout. The report's stdout is locked once and written through a buffer, so a long listing is not a separate write for every line.

`symveil learn --stats` scans and prints file and category counts, including `common_words`. It does not prompt, does not write `learned.toml` or a report, and does not print the words. Symbol, host, and domain decisions that are ordinary English, a tool name, a JSON Schema keyword, an agent field, or a token shorter than four letters are not written as rules. The proxy also skips those rules when it loads an older file, and `symveil check` reports them as `common_words`. A name you confirmed is still a term. A hostname with a distinctive label is still a host.

A learned literal is wrapped in `\b` only on a side that is a word boundary in the source. A password glued to `-p` is not wrapped on that side, because `\b` would never match. Product codes such as `TDH-4471` and `FAN-ALPHA-2` are stored as prefix-and-tail patterns. A prefix of three letters or fewer (`TDH`, `FAN`) is not stored as a term, because a case-insensitive term with suffixes also matches `fan.git` and `TDH_API_KEY`. The full identifier (`TDH_FAN_MAX`, `tundrahorn_fan_init`) is stored as a literal instead. An internal hostname may contain underscores (`db_backup.fan_line.internal`). A line with a space is separate company or product terms, so `Exempla Tundrahorn` files both words and matches `Exemplas`, `Exem-pla`, and `tundrahorn_fan`. `person Ren Testdotter` stores a person. Two capitalised words of four letters or more are terms even if they were marked as a person. Common words, header words (`Author`, `Date`, `Subject`), and weekday or month tokens stay hidden until `[v]`. `[a]` on the other-identifiers group skips them and remembers the skip; `a redact` is the explicit choice. A skip writes no rule, and the next run does not ask again. Phone numbers, Swedish personnummer, and IPv6 are not listed: the proxy's built-in detectors cover them, and phone and personnummer apply only when `[redact.pii]` is on. The scan summary names skipped extensions and directories (`.pdf`, `.png`, `dist/`). `--include-skipped` reads printable runs from those files, except `.git`, and drops a host whose labels are not a legal hostname. Quit lists secrets that were shown and not decided. A rule that does not match its own source line is not written.

The default output is `$XDG_CONFIG_HOME/symveil/learned.toml`, or `~/.config/symveil/learned.toml`. `--out` chooses another path, which must not be inside the scanned tree. The file is mode `0600`. It holds the strings you marked, including secrets, because the proxy has to match them and a later run has to know what you decided. Do not commit it.

On startup the proxy merges that file when `[redact] learned` points at it, or `SYMVEIL_LEARNED` is set, or the default path exists. Names and people append to `[redact.names]`. Secret and symbol rows append to `[[redact.secrets]]`. Keep rows append to `redact.allow`. Allow entries are exact. A builtin secret is still masked if you kept it: allow does not exempt secrets. An email address is still masked. The email rule does not depend on `[redact.pii]`. A missing default file is not an error. A path you set that is missing is an error. A request with more than 500 redactions, or more than 5% of its tokens once the body is long enough that one secret is not the whole request, is logged as a warning. The line names the path and the counts, and points at `symveil check`. It does not include the redacted text. With learned rules off, only the 5% test is used, and the line counts keyword hits, vault entries, and other detector hits instead of mentioning learned symbols.

This is a mechanical pass over tokens, string literals, the builtin secret detectors (including base64), high-entropy tokens, addresses, hosts, and repeated capitalised words in comments. Common keywords are dropped. It will miss names you did not type and secrets that do not look like the builtin shapes. It will also flag words that are not sensitive. A clean report does not mean a later request is safe to send. The proxy only sees clients that use it. Learn does not sandbox anything.

```bash
symveil learn /path/to/tree
symveil learn /path/to/tree --stats
symveil learn /path/to/tree --report
symveil learn /path/to/tree --report --full
symveil learn /path/to/tree --quiet --report --report-file /tmp/learn-report.txt
symveil learn /path/to/tree --exclude 'bsp/**' --exclude '*.patch' --report
symveil learn /path/to/tree --out "$HOME/.config/symveil/learned.toml"
```

The synthetic tree for a manual trial is `make leak-corpus`, which writes `target/leak-corpus` and leaves it there. `make leak-test` also writes `target/leak-report/corpus`, and the next measurement deletes that directory. There is no `corpus-a` directory.

```bash
make leak-corpus
./target/release/symveil learn target/leak-corpus --report
```

Point the proxy at a non-default file with `learned = "learned.toml"` under `[redact]` (path relative to the repository root).

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
shellcheck -s sh -x scripts/symveil-claude scripts/symveil-grok scripts/symveil-common.sh scripts/grok-smoke.sh scripts/claude-smoke.sh contrib/grok-smoke-notify.sh contrib/claude-smoke-notify.sh
make leak-test
make leak-streak
```

`make leak-test` prints `NOT SAFE` and then `gated leaks: 0` on a passing run. NOT SAFE is the work-use verdict (no real-client pass). The makefile `leak-streak` line `SAFE` means three runs exited 0, which means zero gated leaks. The report verdict stays NOT SAFE. Details: [tests/leak/RUNBOOK.md](tests/leak/RUNBOOK.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
