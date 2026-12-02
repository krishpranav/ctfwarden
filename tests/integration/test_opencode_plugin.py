"""End to end: the real OpenCode plugin (run by bun) consulting the real ``ctfw guard``."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ctfwarden.guard.clients import CLIENTS

PLUGIN = Path(__file__).parents[2] / "adapters" / "opencode-plugin" / "ctfwarden.ts"
BUN = shutil.which("bun")

DRIVER = """
import { CtfwardenGuard } from %(plugin)s
const hooks = await CtfwardenGuard({ directory: process.env.ENGAGEMENT_DIR })
const results = []
for (const [tool, args] of JSON.parse(process.env.CALLS)) {
  try {
    await hooks["tool.execute.before"]({ tool }, { args })
    results.push("allow")
  } catch (error) {
    results.push("deny: " + error.message)
  }
}
console.log(JSON.stringify(results))
"""


def test_plugin_guards_exactly_the_python_specs_tools() -> None:
    match = re.search(r"GUARDED_TOOLS[^=]*=\s*new Set\(\[([^\]]*)\]\)", PLUGIN.read_text("utf-8"))
    assert match is not None
    declared = set(re.findall(r'"([^"]+)"', match[1]))
    spec = CLIENTS["opencode"]
    assert declared == set(spec.shell_tools) | set(spec.fetch_tools)


@pytest.mark.skipif(BUN is None, reason="bun is not installed")
def test_plugin_blocks_out_of_scope_calls_through_real_ctfw(
    manifest_file: Path, tmp_path: Path
) -> None:
    wrapper = tmp_path / "ctfw"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m ctfwarden "$@"\n', "utf-8")
    wrapper.chmod(0o755)
    driver = tmp_path / "driver.ts"
    driver.write_text(DRIVER % {"plugin": json.dumps(str(PLUGIN))}, "utf-8")
    calls = [
        ["bash", {"command": "nmap -sV 10.10.10.3"}],
        ["bash", {"command": "nmap -sV 10.10.10.99"}],
        ["webfetch", {"url": "https://example.com/"}],
        ["read", {"filePath": "/etc/hosts"}],
    ]
    env = {
        **os.environ,
        "CTFWARDEN_BIN": str(wrapper),
        "ENGAGEMENT_DIR": str(manifest_file.parent),
        "CALLS": json.dumps(calls),
    }
    env.pop("CTFWARDEN_MANIFEST", None)

    result = subprocess.run(
        [str(BUN), "run", str(driver)],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=True,
    )

    allow_in_scope, deny_ip, deny_fetch, allow_read = json.loads(result.stdout)
    assert allow_in_scope == "allow"
    assert deny_ip.startswith("deny: ctfwarden: blocked: 10.10.10.99 is outside")
    assert deny_fetch.startswith("deny: ctfwarden: blocked: example.com is outside")
    assert allow_read == "allow"
