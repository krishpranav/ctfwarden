// Run with: bun test adapters/opencode-plugin
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { CtfwardenGuard, GUARDED_TOOLS, askGuard, parseDecision } from "./ctfwarden"

let dir = ""

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "ctfwarden-plugin-"))
})

afterAll(() => {
  rmSync(dir, { recursive: true, force: true })
})

function fakeGuard(name: string, body: string): string {
  const path = join(dir, name)
  writeFileSync(path, `#!/bin/sh\n${body}\n`)
  chmodSync(path, 0o755)
  return path
}

function reasonOf(verdict: Awaited<ReturnType<typeof askGuard>>): string {
  expect(verdict.decision).toBe("deny")
  return verdict.decision === "deny" ? verdict.reason : ""
}

const envelope = { tool: "bash", args: { command: "nmap 10.10.10.3" }, cwd: tmpdir() }

describe("askGuard", () => {
  test("passes the envelope on stdin, the client flag on argv, and runs in the project", async () => {
    const captured = join(dir, "captured.json")
    const argv = join(dir, "argv.txt")
    const where = join(dir, "cwd.txt")
    const bin = fakeGuard(
      "capture",
      `echo "$@" > ${argv}; pwd -P > ${where}; cat > ${captured}; echo '{"decision":"allow"}'`,
    )
    const inProject = { ...envelope, cwd: dir }

    expect(await askGuard(inProject, { CTFWARDEN_BIN: bin })).toEqual({ decision: "allow" })
    expect(JSON.parse(readFileSync(captured, "utf8"))).toEqual(inProject)
    expect(readFileSync(argv, "utf8").trim()).toBe("guard --client opencode")
    expect(readFileSync(where, "utf8").trim()).toBe(realpathSync(dir))
  })

  test("fails closed when the binary cannot even be spawned", async () => {
    const verdict = await askGuard({ ...envelope, cwd: dir }, { CTFWARDEN_BIN: "bad\u0000name" })
    expect(reasonOf(verdict)).toContain("could not run")
  })

  test("returns the guard's denial reason", async () => {
    const bin = fakeGuard("deny", `cat >/dev/null; echo '{"decision":"deny","reason":"ctfwarden: blocked: nope"}'`)
    expect(reasonOf(await askGuard(envelope, { CTFWARDEN_BIN: bin }))).toBe("ctfwarden: blocked: nope")
  })

  test("fails closed when the binary is missing", async () => {
    const verdict = await askGuard(envelope, { CTFWARDEN_BIN: join(dir, "does-not-exist") })
    expect(reasonOf(verdict)).toContain("could not run")
  })

  test("fails closed on a non-zero exit, reporting stderr", async () => {
    const bin = fakeGuard("crash", `cat >/dev/null; echo 'usage: ctfw' >&2; exit 2`)
    expect(reasonOf(await askGuard(envelope, { CTFWARDEN_BIN: bin }))).toContain(
      "guard exited with status 2: usage: ctfw",
    )
  })

  test("fails closed when the guard exits without reading stdin", async () => {
    const bin = fakeGuard("early-exit", `exit 1`)
    expect(reasonOf(await askGuard(envelope, { CTFWARDEN_BIN: bin }))).toContain("status 1")
  })

  test("fails closed on a timeout", async () => {
    const bin = fakeGuard("slow", `sleep 5`)
    const verdict = await askGuard(envelope, { CTFWARDEN_BIN: bin }, 200)
    expect(reasonOf(verdict)).toContain("timed out after 200 ms")
  })
})

describe("parseDecision", () => {
  test.each([
    ["not json", "not JSON"],
    ["[]", "unexpected shape"],
    ['{"decision":"maybe"}', "unexpected shape"],
    ['{"decision":"deny"}', "unexpected shape"],
    ['{"decision":"deny","reason":7}', "unexpected shape"],
  ])("treats %p as a denial", (stdout, expected) => {
    expect(reasonOf(parseDecision(stdout))).toContain(expected)
  })
})

describe("tool.execute.before", () => {
  test("only bash and webfetch are guarded", () => {
    expect([...GUARDED_TOOLS].sort()).toEqual(["bash", "webfetch"])
  })

  test("other tools never start the guard", async () => {
    process.env.CTFWARDEN_BIN = fakeGuard("never", `exit 1`)
    const hooks = await CtfwardenGuard({ directory: dir })
    await expect(hooks["tool.execute.before"]({ tool: "read" }, { args: {} })).resolves.toBeUndefined()
  })

  test("a denial blocks the call with the guard's reason", async () => {
    process.env.CTFWARDEN_BIN = fakeGuard(
      "deny-hook",
      `cat >/dev/null; echo '{"decision":"deny","reason":"ctfwarden: blocked: out of scope"}'`,
    )
    const hooks = await CtfwardenGuard({ directory: dir })
    await expect(
      hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "nmap 10.10.10.99" } }),
    ).rejects.toThrow("ctfwarden: blocked: out of scope")
  })

  test("an allow lets the call run", async () => {
    process.env.CTFWARDEN_BIN = fakeGuard("allow-hook", `cat >/dev/null; echo '{"decision":"allow"}'`)
    const hooks = await CtfwardenGuard({ directory: dir })
    await expect(
      hooks["tool.execute.before"]({ tool: "webfetch" }, { args: { url: "http://box.htb/" } }),
    ).resolves.toBeUndefined()
  })
})
