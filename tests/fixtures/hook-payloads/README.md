# Hook payload fixtures

Representative pre-tool hook inputs for each supported client, used by
`tests/contract/test_hook_adapters.py`. Contract tests substitute `cwd` and the command.

| Client | Source of truth | Provenance |
|---|---|---|
| Claude Code | `PreToolUse` hook docs | doc-derived |
| Codex CLI | `codex-rs/hooks/schema/generated/pre-tool-use.command.input.schema.json` | schema-derived (all required fields) |
| Gemini CLI | `geminicli.com/docs/hooks/reference` + `ShellToolParams.command` | doc + source-derived |
| OpenCode | ctfwarden's own plugin envelope (`adapters/opencode-plugin/`) | defined by this project |

Replace doc-derived fixtures with payloads captured from real sessions when available
(see `docs/capability-matrix.md`, "Open items to verify live"). Never commit captured
payloads that contain real session ids, paths with personal names, or engagement data.
