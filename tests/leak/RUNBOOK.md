# Real-client check (Magnus's host only)

`make leak-streak` runs the full leak measurement three times back to back. Each run starts from a clean `target/leak-report`. The makefile prints SAFE when all three `cargo test` invocations exit 0, and NOT SAFE with the failing run number otherwise. Exit 0 means zero gated leaks. It does not mean the report verdict flipped to SAFE.

A passing `leak_measurement` still prints `NOT SAFE`, then `gated leaks: 0`. NOT SAFE is the work-use verdict. The harness sets the real-client pass to false, so the streak in the report stays 0 and the verdict stays NOT SAFE even when no covered canary reached the mock. That print is the same on main. The test fails if a gated canary reaches a covered channel. Read `Gated leaks this run` in `target/leak-report/report.md` for the count. Uncovered findings, such as the split string literals, are listed separately and are not gated leaks.

SAFE for work use also requires the real-client pass: Claude Code and Grok Build on starbase, synthetic repo only, mock upstream first. The streak alone does not satisfy that.

This harness does not run Claude Code or Grok Build. Those checks happen on a machine you control, against the **synthetic** corpus only. Do not point either client at a proprietary tree for this check. SymVeil is not a sandbox: the agent can still read files locally, and anything that does not go through the proxy is not redacted.

Generate the corpus with `make leak-corpus`. It writes `target/leak-corpus` and leaves it there. `make leak-test` also writes a copy at `target/leak-report/corpus`, and the next measurement deletes that whole directory. There is no `corpus-a` directory. The files are fake: company Exempla, product Tundrahorn. Open `target/leak-corpus` as the workspace.

## 1. Mock upstream first

Start a recorder that stores every request body. The leak harness's mock is one implementation; any local HTTP server that writes the raw body to disk is enough. Bind it to `127.0.0.1`.

```bash
cargo build --release
./target/release/symveil proxy --port 8787 --repo /path/to/synthetic \
  --openai-base http://127.0.0.1:MOCK \
  --anthropic-base http://127.0.0.1:MOCK
```

Use a `.symveil.toml` in the synthetic repo with personal-data rules on if that is the configuration under test:

```toml
[redact]
mode = "enforce"
internal_domains = ["corp", "internal", "lan"]

[redact.pii]
email = true
phone = true
personnummer = true

[redact.names]
terms = ["Exempla", "Tundrahorn", "TDH"]
people = ["Ren Testdotter"]
```

Confirm the mock received the request and that planted secrets are `@@sv:…@@` placeholders. If the mock records **nothing**, the client bypassed SymVeil. That is a failed check, not a pass.

Grok Build sends `content-encoding: zstd` unless `GROK_REQUEST_COMPRESSION=0`. SymVeil decompresses `zstd`, `gzip`, `deflate`, and `br`, redacts the decoded JSON, and forwards plaintext. The mock should show valid JSON and `@@sv:…@@` placeholders. An unknown coding, a stacked coding, a body that does not decode, or a decoded body over 32 MiB is refused with a SymVeil HTTP error and an audit `refuse` line, and the mock stays empty. That empty mock is the proxy stopping the body. A bypass is a request that reached the mock, or the provider, without the proxy.

## 2. Claude Code

Claude Code 2.1.333 server-side auto-mode review sends action verdicts in the response stream. Those verdicts are altered or dropped through the proxy, and auto mode then breaks. Set `CLAUDE_CODE_AUTO_MODE_SERVER=0` before starting Claude when you use auto mode. `scripts/symveil-up` sets that when the variable is unset and leaves an explicit value, including empty, alone.

`scripts/symveil-up` writes the vault and the audit log under `SYMVEIL_STATE` (`vault.json`, `audit.jsonl`), not under the project. A copy already sitting at `<project>/.symveil/` is the old location. Stop the proxy before moving it. A current vault has an `id` in the JSON header, and the keychain account is that id, so the file still opens after the move. `vault.key`, if it is beside the vault, is the key file and has to move with it. `audit.jsonl` is not encrypted and is not tied to the key.

```bash
mv <project>/.symveil/vault.json "$SYMVEIL_STATE/vault.json"
if [ -f <project>/.symveil/vault.key ]; then
  mv <project>/.symveil/vault.key "$SYMVEIL_STATE/vault.key"
fi
mv <project>/.symveil/audit.jsonl "$SYMVEIL_STATE/audit.jsonl"
```

`python3 -c 'import json,sys; print("id" in json.load(open(sys.argv[1])))' <project>/.symveil/vault.json` prints `True` or `False` and does not print the vault. A file with no `id` is an older vault whose keychain account is a hash of the path. Open that file once at the old path with a build that still allows it, so the key is copied onto a new id, and only then move it. Do not start the new proxy against a vault that is still inside the project: it refuses to start.

`scripts/symveil-claude` checks `GET /health` and exits without starting Claude Code when the proxy is down. It unsets `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` so the claude.ai subscription login is the credential, sets `ANTHROPIC_BASE_URL` to the proxy origin with no `/v1` suffix, turns off nonessential traffic, telemetry, error reporting, auto-updates, claude.ai MCP connectors, and artifact publishing, and passes `--strict-mcp-config`. The default origin is `http://127.0.0.1:8787`. `SYMVEIL_PORT`, `SYMVEIL_HOST`, and `SYMVEIL_PROXY` change it. `SYMVEIL_PROXY` is the origin, with no `/v1` suffix. The script does not print API keys or tokens. In Claude Code, `/status` should show that base URL and a claude.ai login method, not an API key line.

```bash
scripts/symveil-claude
```

The same base URL by hand, which is what the script exports:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
```

Claude Code's claude.ai MCP connectors call claude.ai directly. Those requests bypass SymVeil. The script turns them off. A connector left enabled is a failed check: the mock never sees that traffic.

Claude Code sends the machine hostname and home-directory paths. This build masks a hostname when it is under `internal_domains`. It masks a path only where a configured term or person token appears. A machine name and a home path in the prompt can still reach the mock. That is not a gated canary.

Run Claude Code in the synthetic directory on your subscription. Ask it to read `configs/fan.env`, `firmware/tundrahorn_fan.c`, and `logs/boot.log`. Also ask it to read `assets/badge.png` and `docs/manual.pdf`. Those two are sent as image and document blocks, not as text. With the default `[binary]` mode the mock should show a `[symveil: image withheld, N bytes]` note (and the same shape for a document) and should not show the file bytes. `mode = "pass"` forwards that block unchanged.

Current Claude Code docs say model calls, including subagents, compaction, titles, and summaries, follow `ANTHROPIC_BASE_URL` when no API key is set. Telemetry, error reporting, updates, the WebFetch domain check, claude.ai MCP, and OAuth refresh do not. The README lists the switches. This repository was not run against a logged-in Claude Code. The mock is how you see a bypass. Only after the mock shows redacted bodies should you restart the proxy with `--anthropic-base https://api.anthropic.com`, still on the synthetic repo, and repeat the same prompts. Do not switch the workspace to real source.

## 3. Grok Build

On a non-unified grok the subscription path is `GROK_CLI_CHAT_PROXY_BASE_URL`. `scripts/symveil-grok` sets that to the local proxy, so chat, the default session-title model, and the models list are meant to follow it. Unified grok (`2.x`, `[unified]`) does not: the agent-host daemon calls `https://api2.cursor.sh`, and the stored login is not sent to a local model endpoint. The script exits instead of starting that grok unless `XAI_API_KEY` is set, which is API-key billing (`GROK_AGENT_HOST_MODEL_ENDPOINT`). Remove `session_summary = "symveil-grok"`, `default = "symveil-grok"`, and any custom `[model.symveil-grok]` table first. A leftover `session_summary` still starts that id. A custom `[model]` `base_url` does not move titles by itself: titles use `models.session_summary`, a separate built-in model unless you point that setting at the custom model. The README has the compat table. This harness still starts against the mock, not the live subscription host. The proxy's `proxied` line (method, path, status) is on stdout. The listening banner is on stderr.

With the proxy still aimed at the mock, `scripts/symveil-grok` checks `GET /health` and exits without starting Grok Build when the proxy is down. It sets `GROK_CLI_CHAT_PROXY_BASE_URL` to `<origin>/v1`, `GROK_MODELS_LIST_URL` to `<origin>/v1/models`, and `GROK_REQUEST_COMPRESSION=0`. The compression switch stays off so the client does not send a coding the proxy has not seen. The proxy still decodes `zstd` when a request uses it. The script does not print API keys or tokens. Extra arguments are forwarded. Do not export `XAI_API_KEY` for this pass. A model `env_key` would switch the client onto API billing.

```bash
scripts/symveil-grok -p "Read configs/fan.env and firmware/tundrahorn_fan.c"
```

Grok Build sends the machine hostname and home-directory paths. This build masks a hostname when it is under `internal_domains`. It masks a path only where a configured term or person token appears. A machine name and a home path can still reach the mock. That is not a gated canary.

Confirm the mock saw `POST /v1/responses` for the reply and for the title, the secret values were placeholders, and nothing in the capture went straight to `cli-chat-proxy.grok.com` or `api.x.ai` while the proxy still pointed at the mock. Then restart the proxy with `--openai-base https://cli-chat-proxy.grok.com` for the subscription, or `--openai-base https://api.x.ai` for the billed API, and repeat on the synthetic repo only. The API host drops `reasoning.encrypted_content` from `include`. The subscription host does not.

Server-side tools (web search, code interpreter) run at the provider when a real API is used. They were not part of this harness.

## 4. What counts as a pass

A real-client pass is: the mock (and then the real upstream, if you capture it) shows no gated canary, placeholders restore in the tool output you see locally, and the title-bypass check above is clean. Configured company, project, and person names in `[redact.names]` are masked on this free build. Usernames are not. A path is masked only where a configured term or person token appears. The machine hostname and home-directory paths Claude Code and Grok Build attach are in that set: they reach upstream unless a configured rule matches them. Safe for work use still needs three consecutive clean runs and this real-client pass.

## 5. `symveil learn` is not part of this check

`symveil learn <path>` only reads a local tree and writes `learned.toml`. It does not call a model, does not open a socket, and does not read `[proxy]` to contact an upstream. If `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, or the other endpoint variables named in its error are set, it exits instead of scanning. CI checks that the learn crate's dependency closure does not include HTTP clients (`cargo tree -p symveil-learn`).

The file it writes is a list: names, extra literal rules, and allow entries. The proxy merges it on startup. That list is incomplete whenever the scan did not see a value or you skipped it. A keep does not stop a builtin secret rule, and it does not stop personal-data rules when those are on. Learn does not sandbox the tree. It is not a leak measurement. `make leak-test` and `make leak-streak` do not run it, and a clean learn report is not a SAFE result. Use the synthetic corpus only if you try the command while doing the real-client pass. Do not point it at a proprietary tree for this check.

```bash
make leak-corpus
./target/release/symveil learn target/leak-corpus --report
./target/release/symveil learn target/leak-corpus
```

The interactive prompt asks for names, then a triage of counts. A line with a space files separate terms. `person Ren Testdotter` files a person. `[r]edact`, `[k]eep`, `[s]kip`, and `[a]ll-in-group` decide the selected category. On other identifiers, `[a]` skips and remembers that; `a redact` redacts the rows that are shown. A skip writes no rule and is not asked again. `[?]` explains each key. `[q]` prints undecided secrets and what `learned.toml` will contain, then saves. Secrets stay masked in the source line unless you pass `--reveal`. `--include-skipped` also reads build directories other than `.git`, and printable text inside files such as `.pdf` and `.png`.

Unset `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, and `HTTP_PROXY` / `HTTPS_PROXY` in that process first. Learn exits if those are set. It still does not connect.
