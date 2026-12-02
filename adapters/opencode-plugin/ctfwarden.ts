/**
 * ctfwarden guard for OpenCode (v1 plugin API, verified on OpenCode 1.18.31).
 *
 * Before every `bash` or `webfetch` call this asks `ctfw guard --client opencode` whether the
 * call stays inside the engagement scope. Anything other than a clear "allow" throws, which
 * blocks the call and shows the reason to the model.
 *
 * Install: copy to `.opencode/plugins/ctfwarden.ts` (`ctfw install` does this). Set
 * `CTFWARDEN_BIN` if `ctfw` is not on PATH. The guard runs in OpenCode's project directory,
 * which is where it looks for `engagement.toml`.
 *
 * Known gap: OpenCode does not run plugin hooks for subagent tool calls (opencode#5894). The
 * ctfwarden sandbox gateway enforces scope for those, as it does for everything else.
 */
import { spawn } from "node:child_process"

/** Must match `CLIENTS["opencode"]` shell_tools + fetch_tools in ctfwarden/guard/clients.py. */
export const GUARDED_TOOLS: ReadonlySet<string> = new Set(["bash", "webfetch"])
export const GUARD_TIMEOUT_MS = 15_000
const MAX_OUTPUT_CHARS = 64 * 1024
const MAX_STDERR_CHARS = 500

export type Decision = { decision: "allow" } | { decision: "deny"; reason: string }
type Environment = Record<string, string | undefined>
type RunResult = { stdout: string } | { problem: string }

function blocked(problem: string): Decision {
  return {
    decision: "deny",
    reason: `ctfwarden: blocked: the guard could not be consulted (${problem}). Ask the user to check the ctfwarden setup.`,
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

export function parseDecision(stdout: string): Decision {
  let value: unknown
  try {
    value = JSON.parse(stdout)
  } catch {
    return blocked("guard output was not JSON")
  }
  if (isRecord(value) && value.decision === "allow") return { decision: "allow" }
  if (isRecord(value) && value.decision === "deny" && typeof value.reason === "string") {
    return { decision: "deny", reason: value.reason }
  }
  return blocked("guard output had an unexpected shape")
}

function exitProblem(code: number | null, signal: string | null, stderr: string): string {
  if (signal) return `guard was killed by ${signal}`
  const detail = stderr.trim()
  return `guard exited with status ${code}${detail ? `: ${detail}` : ""}`
}

type RunOptions = { cwd: string; env: Environment; timeoutMs: number }

function run(command: string[], input: string, options: RunOptions): Promise<RunResult> {
  return new Promise((resolve) => {
    const [bin, ...args] = command
    let stdout = ""
    let stderr = ""
    let settled = false
    const finish = (result: RunResult) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(result)
    }
    let child: ReturnType<typeof spawn>
    try {
      child = spawn(bin, args, { cwd: options.cwd, env: options.env, stdio: ["pipe", "pipe", "pipe"] })
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      resolve({ problem: `could not run ${bin}: ${message}` })
      return
    }
    const timer = setTimeout(() => {
      child.kill("SIGKILL")
      finish({ problem: `guard timed out after ${options.timeoutMs} ms` })
    }, options.timeoutMs)
    child.stdout!.setEncoding("utf8").on("data", (chunk: string) => {
      stdout += chunk
      if (stdout.length > MAX_OUTPUT_CHARS) {
        child.kill("SIGKILL")
        finish({ problem: "guard output was too large" })
      }
    })
    child.stderr!.setEncoding("utf8").on("data", (chunk: string) => {
      stderr = (stderr + chunk).slice(-MAX_STDERR_CHARS)
    })
    child.on("error", (error: Error) => finish({ problem: `could not run ${bin}: ${error.message}` }))
    child.on("close", (code: number | null, signal: string | null) =>
      finish(code === 0 && !signal ? { stdout } : { problem: exitProblem(code, signal, stderr) }),
    )
    // A guard that exits before reading stdin raises EPIPE here; "close" reports the outcome.
    child.stdin!.on("error", () => undefined)
    child.stdin!.end(input)
  })
}

export async function askGuard(
  envelope: { tool: string; args: unknown; cwd: string },
  env: Environment = process.env,
  timeoutMs: number = GUARD_TIMEOUT_MS,
): Promise<Decision> {
  const command = [env.CTFWARDEN_BIN || "ctfw", "guard", "--client", "opencode"]
  const result = await run(command, JSON.stringify(envelope), { cwd: envelope.cwd, env, timeoutMs })
  return "stdout" in result ? parseDecision(result.stdout) : blocked(result.problem)
}

export const CtfwardenGuard = async ({ directory }: { directory: string }) => ({
  "tool.execute.before": async (input: { tool: string }, output: { args: unknown }) => {
    if (!GUARDED_TOOLS.has(input.tool)) return
    const verdict = await askGuard({ tool: input.tool, args: output.args, cwd: directory })
    if (verdict.decision !== "allow") throw new Error(verdict.reason)
  },
})
