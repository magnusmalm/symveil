# Changelog

## [0.1.0] - 2026-12-15

What is on `main` for this numbered release. Replace `Unreleased` with the date when a tag is cut. This tree does not sandbox the client, the tools that client runs, or any other process.

SymVeil is a local proxy. It masks secrets, listed names, and learned terms in a request before that request is forwarded, and it restores placeholders in the response, including a streamed reply. Builtin secret shapes and email addresses are masked on every request. Phone numbers and Swedish identity numbers stay off unless `[redact.pii]` turns them on. Keyword lists and name terms are config. `symveil learn` scans a local tree and writes a learned file. That scan does not open a network connection.

The proxy accepts Anthropic `/v1/messages`, OpenAI-compatible `/v1/*` chat and responses, and Gemini generateContent and code-assist routes. Upstream TLS offers X25519MLKEM768 first. Model routes require a per-launch token. `GET /health` stays open and reports the proxy pid and the state directory.

Thinking text and other sealed fields are not rewritten. A term that would refuse thinking text refuses the request. With `drop_poisoned_thinking` on, those thinking blocks are removed from older assistant turns and are not forwarded. The latest assistant turn is still refused when it is the last message. The switch is off by default.

The thinking drop now catches terms first stored in the vault during the same request (#63).

The vault and the audit log stay in the state directory, outside the project. The vault is encrypted. `symveil vault list` prints the category, the rule, the length, and whether the rule is learned. It does not print the value, the placeholder, or a hash. Image, document, and file blocks are withheld by default.

`scripts/symveil-up` starts the proxy and one client. If the port is already held, it names the holder and does not start a second client. `--stop` signals that session. `--takeover` stops it and then starts. SIGHUP on the wrapper stops the proxy, so a dropped session does not leave the port held. A bypass alarm can warn when the client this launch starts connects to a TCP port other than the proxy. It is a detector. SymVeil does not sandbox the client.

No git tag and no GitHub Release are part of this entry. The four crates stay `publish = false`.
