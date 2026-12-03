"""Engagement workspace state stored under ``.ctf/`` next to ``engagement.toml``.

- ``kill``: the kill switch, ``{"engaged_at": <ISO-8601>, "reason": <str>}``. While the file
  exists every guard check denies; an unreadable record still counts as engaged (fail closed).
- ``network.json``: ``{"local_addresses": [<IP>, ...]}``, addresses that belong to the sandbox
  itself (e.g. the VPN ``tun0`` callback address), written by ``ctfw up``. They count as local.
  Only private addresses are accepted, so a tampered file cannot whitelist the internet.
- ``evidence.jsonl``: the hash-chained evidence log (:mod:`ctfwarden.evidence`): guard
  decisions, checkpoints, flag claims and operator decisions.

State is read with :func:`read_regular_file` (never follows symlinks, never blocks on a FIFO).
In the contained sandbox ``.ctf/`` is read-only to the agent; outside it this layer is advisory.
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ctfwarden.errors import StateError
from ctfwarden.evidence import EvidenceLog, EvidenceRecord
from ctfwarden.files import read_regular_file, write_private_file
from ctfwarden.scope.targets import IPAddress, NetworkTarget, is_public_network

STATE_DIRNAME = ".ctf"
STATE_DIR_MODE = 0o700
KILL_SWITCH_FILENAME = "kill"
NETWORK_STATE_FILENAME = "network.json"
EVIDENCE_FILENAME = "evidence.jsonl"
MAX_KILL_REASON_LENGTH = 200
MAX_STATE_FILE_BYTES = 64 * 1024
UNKNOWN_KILL_REASON = "no reason recorded"


@dataclass(frozen=True, slots=True)
class Workspace:
    """The directory holding ``engagement.toml`` and its ``.ctf/`` state."""

    root: Path

    @classmethod
    def for_manifest(cls, manifest_path: Path) -> Workspace:
        return cls(manifest_path.resolve().parent)

    @property
    def state_dir(self) -> Path:
        return self.root / STATE_DIRNAME

    @property
    def kill_switch_path(self) -> Path:
        return self.state_dir / KILL_SWITCH_FILENAME

    @property
    def network_state_path(self) -> Path:
        return self.state_dir / NETWORK_STATE_FILENAME

    @property
    def evidence_path(self) -> Path:
        return self.state_dir / EVIDENCE_FILENAME

    def evidence_log(self) -> EvidenceLog:
        return EvidenceLog(self.evidence_path)

    def record(
        self, kind: str, data: Mapping[str, object], *, now: datetime, operator: bool = False
    ) -> EvidenceRecord:
        """Append one record to the evidence log, creating ``.ctf/`` if needed.

        ``operator`` records (flag decisions, replays, the kill switch) may use the space the log
        keeps in reserve, so an agent that fills the log cannot lock the operator out.
        """
        self.ensure_state_dir()
        return self.evidence_log().append(kind, data, now=now, operator=operator)

    def ensure_state_dir(self) -> Path:
        try:
            self.state_dir.mkdir(mode=STATE_DIR_MODE, exist_ok=True)
            self.state_dir.chmod(STATE_DIR_MODE)
        except OSError as error:
            raise StateError(
                f"cannot create {self.state_dir}: {error.strerror or error}"
            ) from error
        return self.state_dir

    def engage_kill_switch(self, reason: str, *, now: datetime) -> None:
        self.ensure_state_dir()
        record = {"engaged_at": now.isoformat(), "reason": reason[:MAX_KILL_REASON_LENGTH]}
        write_private_file(self.kill_switch_path, json.dumps(record) + "\n", replace=True)

    def release_kill_switch(self) -> bool:
        """Remove the kill switch; returns whether it was engaged."""
        try:
            self.kill_switch_path.unlink()
        except FileNotFoundError:
            return False
        return True

    def kill_switch_reason(self) -> str | None:
        """``None`` when released, otherwise the recorded reason (fail closed if unreadable)."""
        if not os.path.lexists(self.kill_switch_path):
            return None
        try:
            record = json.loads(_read_state(self.kill_switch_path))
        except (OSError, ValueError):  # unreadable, FIFO, symlink, not JSON: still engaged
            return UNKNOWN_KILL_REASON
        reason = record.get("reason") if isinstance(record, dict) else None
        if not isinstance(reason, str) or not reason.strip():
            return UNKNOWN_KILL_REASON
        return reason.strip()[:MAX_KILL_REASON_LENGTH]

    def local_addresses(self) -> frozenset[IPAddress]:
        """Sandbox-owned addresses; empty before ``ctfw up`` has written them."""
        path = self.network_state_path
        if not os.path.lexists(path):
            return frozenset()
        try:
            return _parse_local_addresses(_read_state(path))
        except (OSError, ValueError) as error:
            raise StateError(f"{path} is invalid ({error}); re-run `ctfw up`") from error


def _parse_local_addresses(text: str) -> frozenset[IPAddress]:
    record = json.loads(text)
    values = record.get("local_addresses") if isinstance(record, dict) else None
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError("'local_addresses' must be a list of IP address strings")
    addresses = frozenset(ipaddress.ip_address(value) for value in values)
    public = sorted(str(a) for a in addresses if is_public_network(_single(a)))
    if public:
        raise ValueError(f"local addresses must be private, got {', '.join(public)}")
    return addresses


def _single(address: IPAddress) -> NetworkTarget:
    return NetworkTarget(ipaddress.ip_network(address))


def _read_state(path: Path) -> str:
    return read_regular_file(path, max_bytes=MAX_STATE_FILE_BYTES, follow_symlinks=False)
