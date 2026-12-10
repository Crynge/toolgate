# Changelog

## 0.1.0 (2026-12-10)

First release.

- Stdio proxy for any MCP server with allow, deny and ask-first rules, argument conditions and path normalisation.
- Secret detection and redaction in arguments and results (cloud, LLM, source control, chat, payment keys, private keys, JWTs, connection strings).
- Prompt-injection and tool-poisoning heuristics, including hidden Unicode and tag-character smuggling.
- Tool pinning to catch rug pulls.
- Local approval page with token auth, timeouts and webhooks.
- Rate limits, JSONL audit log and `toolgate audit` summaries.
- CLI: `run`, `inspect`, `check`, `scan`, `audit`, `pins`, `init`.
