# ctfwarden

Scope-enforced, model-agnostic agent harness for **authorized** CTF labs — Hack The Box,
TryHackMe, CTFd events and local labs. Works with Claude Code, OpenAI Codex CLI, Gemini CLI
and OpenCode (any provider, including local models).

> **Status: pre-alpha, under active development.** Not ready for use yet.

## Why

Agent CLIs are already strong CTF players. What they lack is a harness that keeps them
inside the lab you are authorized to attack, keeps state across long multi-stage boxes,
and refuses to report a flag it cannot prove. ctfwarden adds exactly that:

- **Network-layer scope enforcement** — the agent runs in a sandbox whose egress is limited
  to your declared targets. The guarantee is identical for every client and model.
- **Engagement manifest + attestation** — nothing starts until scope, platform and an
  explicit "this event permits AI agents" acknowledgement are declared.
- **Proof-of-flag** — flags count only when reproducible from evidence.
- **Structured workflow** — stages, checkpoints, stuck detection, coach (hint-only) mode,
  spoiler-safe writeups.

See [docs/capability-matrix.md](docs/capability-matrix.md) for per-client integration details and
[docs/state-and-flags.md](docs/state-and-flags.md) for the evidence log, flag proof levels and
the MCP server.

## Commands so far

| Command | Purpose |
|---|---|
| `ctfw init` / `ctfw validate` | write and check `engagement.toml` (scope, platform, attestation) |
| `ctfw guard --client …` | hook entry point: allow or deny one agent shell/fetch call |
| `ctfw kill` / `ctfw resume` | engage or release the kill switch |
| `ctfw status` | resume brief: stage, flags, recent denials, evidence head |
| `ctfw evidence verify [--anchor HEAD]` | check the hash-chained evidence log |
| `ctfw flag list\|confirm\|reject\|replay` | the flag ledger and operator verification |
| `ctfw mcp` | MCP server (stdio) with engagement and flag tools for the agent |

## Acceptable use

ctfwarden is for authorized training environments and competitions whose rules permit AI
agents. Do not point it at systems you are not explicitly authorized to test.

## License

MIT — see [LICENSE](LICENSE).
