# Client capability matrix

Verified 2026-12-02 (Phase 0). Re-verify on every client upgrade; contract tests in
`tests/contract/` pin the shapes below against fixtures in `tests/fixtures/hook-payloads/`.

| Versions verified | Claude Code 2.1.334 · Codex CLI 0.163.0 · Gemini CLI 0.46.0 · OpenCode 1.18.31 |
|---|---|

## Summary

| Capability | Claude Code | Codex CLI | Gemini CLI | OpenCode |
|---|---|---|---|---|
| Pre-tool hook event | `PreToolUse` | `PreToolUse` | `BeforeTool` | plugin `tool.execute.before` |
| Shell tool name | `Bash` | `Bash` | `run_shell_command` | `bash` |
| Command location | `tool_input.command` | `tool_input.command` | `tool_input.command` | `output.args.command` |
| Client-side fetch tool | `WebFetch` → `tool_input.url` | — (web search is hosted) | `web_fetch` → `tool_input.prompt` (embeds ≤20 URLs) | `webfetch` → `output.args.url` |
| Deny mechanism | stdout JSON `hookSpecificOutput.permissionDecision: "deny"` (exit 0) or exit 2 + stderr | same JSON shape, or exit 2 + stderr | stdout JSON `{"decision":"deny","reason":…}` (exit 0) or exit 2 + stderr | `throw new Error(reason)` |
| Reason reaches model | yes | undocumented for PreToolUse — verify live | yes (as tool error) | yes (as tool error) |
| Session-start context | `SessionStart` → `additionalContext` | `SessionStart` → `additionalContext` | `SessionStart` → `additionalContext` | n/a (use instructions file) |
| Hook trust gate | settings/plugin install | **must be trusted via `/hooks`** (hash-pinned) | project hooks fingerprinted; warns on change | plugin load |
| Known enforcement gaps | — | doc: "a useful guardrail, not a complete enforcement boundary"; hosted tools not covered | — | does not intercept subagent tool calls (opencode#5894) |
| Skills location (project) | plugin `skills/` or `.claude/skills/` | `AGENTS.md` + `.agents/skills/` (verify) | `.gemini/skills/` or `.agents/skills/` | `.opencode/skills/`, also `.claude/skills/`, `.agents/skills/` |
| MCP config | `.mcp.json` / plugin | `config.toml` `[mcp_servers.<name>]` | `settings.json` `mcpServers` | `opencode.json` `mcp` |
| Headless mode | `claude -p` | `codex exec` | `gemini -p` | `opencode run` |
| Model flag | `--model` | `-m/--model` | `-m/--model` | `-m provider/model` |
| JSON output | `--output-format json\|stream-json` | `--json` (verify) | `-o json\|stream-json` | `--format json` |

**Design consequence:** client hooks have documented gaps, so they are layer L3 (advisory early-deny).
The enforcement boundary is the sandbox gateway (L1/L2), identical for every client and model.

## Per-client contracts

### Claude Code — `PreToolUse`
- Config: plugin `hooks/hooks.json` or `settings.json` → `hooks.PreToolUse[].matcher` (regex on tool name).
- Input (stdin): `session_id`, `transcript_path`, `cwd`, `permission_mode`, `hook_event_name`,
  `tool_name`, `tool_input`, `tool_use_id`.
- Deny: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"…"}}`.

### Codex CLI — `PreToolUse`
- Source: <https://developers.openai.com/codex/hooks> and generated schema
  `codex-rs/hooks/schema/generated/pre-tool-use.command.input.schema.json`.
- Config: `~/.codex/hooks.json`, trusted project `.codex/hooks.json`, or `[[hooks.PreToolUse]]` in `config.toml`.
  Matcher is a regex on `tool_name`. Default timeout 600 s.
- Input required fields (schema): `cwd`, `hook_event_name`, `model`, `permission_mode`, `session_id`,
  `tool_input`, `tool_name`, `tool_use_id`, `transcript_path`, `turn_id`.
- Deny: same `hookSpecificOutput` shape as Claude Code; legacy `{"decision":"block","reason":…}` accepted.
- Unsupported outputs (`ask`, `continue:false`, …) **fail open** — adapters must never emit them.

### Gemini CLI — `BeforeTool`
- Source: <https://geminicli.com/docs/hooks/reference/>; shell param verified in
  `packages/core/src/tools/shell.ts` (`ShellToolParams.command`).
- Config: `.gemini/settings.json` → `hooks.BeforeTool[]` with `matcher` (regex), `hooks[].type: "command"`,
  `timeout` in **milliseconds**.
- Input: `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `timestamp`, `tool_name`, `tool_input`.
- Deny: exit 0 + `{"decision":"deny","reason":"…"}` (reason sent to the agent as a tool error).
  Non-JSON stdout defaults to **allow** — adapters must always emit valid JSON.
- Verified in the 0.46.0 bundle: `isBlockingDecision()` is `decision === "block" || "deny"`, so `{}`
  is a no-op allow; `web_fetch` takes a single `prompt` string that embeds the URLs.

### OpenCode — plugin `tool.execute.before`
- Source: v1 plugin docs (`services/site/src/docs/v1/content/plugins.mdx` in anomalyco/opencode).
- Location: `.opencode/plugins/*.ts|js` or `~/.config/opencode/plugins/`.
- Shape: `export const P = async (ctx) => ({ "tool.execute.before": async (input, output) => { … } })`;
  `input.tool === "bash"`, command at `output.args.command`; `throw new Error(reason)` blocks.
- Verified in the 1.18.31 binary: the trigger passes `input = {tool, sessionID, callID}`,
  `output = {args}`; `webfetch` takes `args.url` (must start with `http://` or `https://`).
- Gap: subagent tool calls bypass plugin hooks (opencode#5894) — gateway covers this.

## How ctfwarden uses these contracts

`ctfw guard --client <claude|codex|gemini|opencode>` reads one payload on stdin and answers in that
client's shape (`src/ctfwarden/guard/clients.py`). Only shell and client-side fetch tools are
checked; every other tool is allowed untouched. The guard never fails open: an unreadable
payload, an invalid manifest or an internal error is answered with a valid **deny** and exit 0.

| Situation | Result |
|---|---|
| No `engagement.toml` entry walking up from the project dir | allow (not an engagement workspace) |
| `--manifest` / `CTFWARDEN_MANIFEST` given but missing or invalid | deny |
| Manifest or state entry that is not a regular file (FIFO, device, dangling symlink) | deny, without blocking |
| Kill switch (`.ctf/kill`) present, even if unreadable | deny every shell/fetch call |
| `.ctf/network.json` lists a public "local" address | deny until `ctfw up` rewrites it |
| Engagement past `expires_at` | deny every shell/fetch call |
| Reference outside scope (and not loopback/unspecified/sandbox-owned) | deny, naming it and the scope |
| `coach` mode and an in-scope target is referenced | deny; the agent explains, the user runs it |

Discovery starts from the client's project directory (`CLAUDE_PROJECT_DIR`, `GEMINI_PROJECT_DIR`;
OpenCode's plugin runs the guard in its project `directory`) or else the hook process's own cwd.
The payload `cwd` is never used: the agent controls it (`cd` persists in Claude Code), so it could
otherwise pick a different manifest or none. `ctfw install` (Phase 5) pins `--manifest` explicitly.

This layer is advisory. An agent with write access to its workspace can delete `engagement.toml`
or `.ctf/kill`, and tools the guard does not know (MCP tools, unlisted shells) are not inspected.
In the contained sandbox the manifest and `.ctf/` are read-only to the agent, and the gateway
enforces scope for every packet regardless of what the hooks see.

## MCP server

`ctfw mcp` speaks MCP over stdio. Verified 2026-12-02 with a scratch engagement and
project-scoped config only (no global config touched):

| Client | Project config | Check | Result |
|---|---|---|---|
| Claude Code 2.1.334 | `.mcp.json` → `{"mcpServers":{"ctfwarden":{"type":"stdio","command":"ctfw","args":["mcp"]}}}` | `claude mcp list` | connected (project servers first need approval in `claude`) |
| Codex CLI 0.163.0 | `config.toml` → `[mcp_servers.ctfwarden]` `command = "ctfw"`, `args = ["mcp"]`, `cwd = "<engagement dir>"` | `codex mcp list` | parsed and enabled; `mcp list` does not connect |
| Gemini CLI 0.46.0 | `.gemini/settings.json` → `mcpServers.ctfwarden` `{command, args, cwd}` | `gemini mcp list` | connected once the folder is trusted (untrusted folders disable all MCP servers) |
| OpenCode 1.18.31 | `opencode.json` → `mcp.ctfwarden` `{"type":"local","command":["ctfw","mcp"],"enabled":true}` | `opencode mcp list` | connected |
| MCP Python SDK 2.3.0 | stdio client | initialize, `tools/list`, every tool, ping | all responses validate; negotiated 2025-11-25 |

Without `--manifest` the server finds `engagement.toml` from its working directory, which each
client sets to the project; `ctfw install` (Phase 5) will pin `--manifest` as it does for hooks.
The guard does not inspect MCP tool calls, and does not need to for ctfwarden's own tools: they
only read the engagement and append records, and never touch a target.

## Open items to verify live (Phase 6)
- Codex: whether `permissionDecisionReason` is surfaced to the model.
- Codex: project skills directory and `--json` flag for `codex exec`.
- All: proxy env (`HTTPS_PROXY`) honored by each CLI for model API traffic (Phase 2).
