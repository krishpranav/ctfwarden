# Engagement state, evidence and flags

Everything ctfwarden knows about an engagement lives in one append-only log,
`.ctf/evidence.jsonl`, next to `engagement.toml`. The status brief, checkpoints and the flag
ledger are all projections of that log: nothing else holds state, so nothing can drift.

## Evidence log

Each line is canonical JSON `{"seq", "at", "kind", "data", "prev", "hash"}`. `hash` is the
SHA-256 of the other fields and `prev` is the previous record's hash, so editing, deleting or
reordering a record breaks the chain. Cutting records off the end does not, which is what the
anchor is for:

```console
$ ctfw evidence verify
evidence log ok: 42 record(s), head 9f2c…
keep this head where the agent cannot write; pass it as --anchor to detect truncation
$ ctfw evidence verify --anchor 9f2c…
```

Appends take an exclusive `flock`, open the file with `O_NOFOLLOW | O_NONBLOCK`, accept only a
regular file and `fsync`, so parallel hook processes extend a single chain and a planted symlink
or FIFO cannot redirect or hang a write. The log is capped at 64 MiB: once full, appends fail
(so guarded calls are denied) and a larger file is never read into memory. Agent-driven records
stop 1 MiB short of the cap, which stays free for the operator's flag decisions, replays and
kill switch.

| Kind | Written by | Data |
|---|---|---|
| `guard.decision` | every guarded shell/fetch call | `client`, `tool`, `verdict`, `text` (clipped to 8000 stored characters), `truncated`, `reason` on deny |
| `checkpoint` | agent (MCP `save_checkpoint`) | `stage`, `summary`, `next_steps` |
| `flag.claim` | agent (MCP `claim_flag`) | `value`, `challenge`, `method`, `evidence`, `artifact` |
| `flag.confirm` / `flag.reject` | operator (`ctfw flag confirm/reject`) | `claim`, `note` / `reason` |
| `flag.replay` | operator (`ctfw flag replay`) | `claim`, `record`, `outcome`, `exit_code`, output hash and size |
| `kill.engage` / `kill.release` | operator (`ctfw kill/resume`) | `reason` / — |

The guard never lets a call run unrecorded during an engagement: if an allowed call cannot be
logged, it is denied instead. Logged text is clipped by its stored (JSON-escaped) size, so a
command of any characters always fits. Readers re-validate every record, decisions included; a
malformed record is reported as a broken log rather than skipped or miscounted.

Everything the agent can influence (commands, reasons, flag fields, checkpoints, the kill
reason) is printed to the operator's terminal with control and invisible characters shown as
escapes such as `\x1b`, so it cannot clear the screen, retitle the window or disguise a line.

## Flags

A claimed flag must match one of the engagement's flag formats and is numbered `F1`, `F2`, …
in claim order (claiming the same value again returns the existing entry). Its status is the
strongest proof on record:

| Status | Meaning | Who |
|---|---|---|
| `rejected` / `verified-platform` | the operator's latest decision: the platform refused / accepted it | operator |
| `verified-replay` | re-running a recorded command printed the flag | operator |
| `artifact-matched` | a saved file inside the engagement directory contains the flag | agent |
| `unverified` | claimed with a method and, ideally, cited evidence records | agent |

Evidence citations must be `guard.decision` records the guard **allowed**. Such a record shows
the guard let a command through, not that it ran or what it printed.

An artifact is named relative to the engagement directory and must contain the flag; its
SHA-256 is stored with the claim. It is opened one directory at a time without following any
symlink, must be a regular file of at most 1 MiB with a single hard link, and must not be
inside `.ctf/`, which is recognised by inode, so `.CTF/` on a case-insensitive disk is refused
too. An artifact shows the flag was seen, not where it came from: the agent can write any file,
which is why the status is `artifact-matched` and not a verification.

### Operator actions

```console
$ ctfw flag list
$ ctfw flag confirm F1 --note "accepted on the platform"
$ ctfw flag reject F2 --reason "wrong box"
$ ctfw flag replay F1 [--record N] [--timeout 120]
```

Confirm, reject and replay need an interactive terminal and a fresh code typed back (the flag
id plus a random suffix, e.g. `F1-3fa9`). Agent shells have no terminal and cannot know the
code in advance, so an agent cannot confirm its own flags in passing. It is not
authentication: an agent driving a pseudo-terminal can read the prompt and answer it. In the
contained sandbox the agent cannot reach the operator's `ctfw` at all.

Replay re-runs the newest replayable shell command among the claim's evidence (or `--record N`).
It refuses a command that was truncated in the log, contains control or invisible characters
(what you are shown must be exactly what runs), or contains the flag itself (`echo FLAG` proves
nothing; this only catches the obvious case, since `printf 'HT''B{…}'` or `base64 -d` would
not contain it, so reading the command is the real check). It re-checks the command against the **current** scope, expiry and kill switch, shows
every line, and warns when the command names no in-scope target, because then the flag in its
output may not come from the target.

The command then runs **on the operator's machine with the operator's privileges**: ctfwarden
only checks that it names nothing out of scope, so read it before typing the code. It runs with
`/bin/sh -c` in a new session, an environment reduced to `PATH`, `HOME`, `USER`, `LOGNAME`,
`SHELL`, locale, `TERM`, `TMPDIR` and `TZ` (no tokens, keys or SSH agent socket), a timeout,
and output read through a pipe of which only the first 1 MiB is kept. The whole process group
is killed afterwards. A flag printed before a timeout still counts. Replaying inside the
sandbox instead is planned with Phase 2.

## Checkpoints and the status brief

The latest `checkpoint` record is the current stage. `ctfw status` (and the MCP
`engagement_status` tool) render a brief for resuming: engagement and scope, expiry, kill
switch, stage, summary and next steps, flags, guard counts and the most recent denials (which
the agent should not retry in another form), and the evidence head.

## MCP server

`ctfw mcp [--manifest PATH]` serves six tools over stdio (MCP protocol 2025-11-25 down to
2024-11-05):

| Tool | Read-only | Purpose |
|---|---|---|
| `engagement_info` | yes | scope, mode, expiry, flag formats, rules, kill switch |
| `engagement_status` | yes | the status brief, plus structured content |
| `recent_activity` | yes | recent guard decisions with record numbers to cite |
| `save_checkpoint` | no | append a checkpoint |
| `claim_flag` | no | append a flag claim |
| `list_flags` | yes | the flag ledger |

Operator actions are not offered over MCP. Every call reloads the manifest and the log, so a
kill switch or manifest edit is seen immediately. Tool failures come back as `isError` results
the model can read; only malformed JSON-RPC becomes a protocol error. Client configuration is in
[capability-matrix.md](capability-matrix.md#mcp-server); `ctfw install` (Phase 5) will write it.

In the contained sandbox (Phase 2) `.ctf/` is read-only to the agent, so the MCP server and
hooks will need a writable evidence path or a separate writer process there.
