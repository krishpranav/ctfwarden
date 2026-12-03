"""Flag ledger: claims, proof by artifact, operator decisions, and the derived status."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.errors import EvidenceError, RecordError
from ctfwarden.flags import (
    MAX_ARTIFACT_BYTES,
    MAX_EVIDENCE_REFS,
    MAX_FLAG_CHARS,
    FlagEntry,
    FlagStatus,
    claim_flag,
    confirm_flag,
    find_flag,
    ledger,
    reject_flag,
)
from ctfwarden.manifest import Manifest, load_manifest
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
USER_FLAG = "HTB{us3r_fl4g}"
ROOT_FLAG = "0123456789abcdef0123456789abcdef"


@pytest.fixture
def manifest(manifest_file: Path) -> Manifest:
    return load_manifest(manifest_file)


@pytest.fixture
def workspace(manifest_file: Path) -> Workspace:
    return Workspace.for_manifest(manifest_file)


def decision(
    workspace: Workspace, text: str, *, verdict: str = "allow", tool: str = "shell"
) -> int:
    data = {"client": "claude", "tool": tool, "verdict": verdict, "text": text, "truncated": False}
    if verdict == "deny":
        data["reason"] = "out of scope"
    return workspace.record("guard.decision", data, now=NOW).seq


def claim(
    workspace: Workspace, manifest: Manifest, value: str = USER_FLAG, **extra: object
) -> FlagEntry:
    options: dict[str, object] = {"challenge": "user", "method": "read user.txt", **extra}
    return claim_flag(workspace, manifest, value=value, now=NOW, **options)  # type: ignore[arg-type]


def current(workspace: Workspace) -> tuple[FlagEntry, ...]:
    return ledger(workspace.evidence_log().records())


class TestClaim:
    def test_claim_is_recorded_and_listed(self, workspace: Workspace, manifest: Manifest) -> None:
        entry = claim(workspace, manifest)
        assert (entry.id, entry.value, entry.challenge) == ("F1", USER_FLAG, "user")
        assert entry.status is FlagStatus.UNVERIFIED
        assert entry.claimed_at == NOW.isoformat()
        assert current(workspace) == (entry,)

    def test_ids_follow_claim_order(self, workspace: Workspace, manifest: Manifest) -> None:
        claim(workspace, manifest)
        second = claim(workspace, manifest, ROOT_FLAG, challenge="root")
        assert [entry.id for entry in current(workspace)] == ["F1", "F2"]
        assert second.id == "F2"

    def test_reclaiming_a_flag_returns_the_existing_entry(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        first = claim(workspace, manifest)
        again = claim(workspace, manifest, f"  {USER_FLAG}  ", challenge="other")
        assert again == first
        assert len(workspace.evidence_log().records()) == 1

    def test_value_must_match_a_flag_format(self, workspace: Workspace, manifest: Manifest) -> None:
        with pytest.raises(RecordError, match=r"HTB\\\{"):
            claim(workspace, manifest, "FLAG{wrong_platform}")

    @pytest.mark.parametrize(
        ("changes", "problem"),
        [
            ({"value": "HTB{" + "a" * MAX_FLAG_CHARS + "}"}, "flag"),
            ({"value": "HTB{a\x00b}"}, "flag"),
            ({"challenge": " "}, "challenge"),
            ({"challenge": "x" * 65}, "challenge"),
            ({"method": ""}, "method"),
            ({"method": "x" * 501}, "method"),
            ({"evidence": list(range(MAX_EVIDENCE_REFS + 1))}, "evidence"),
        ],
    )
    def test_invalid_claims_are_refused(
        self, workspace: Workspace, manifest: Manifest, changes: dict[str, object], problem: str
    ) -> None:
        options = {"value": USER_FLAG, **changes}
        value = str(options.pop("value"))
        with pytest.raises(RecordError, match=problem):
            claim(workspace, manifest, value, **options)
        assert current(workspace) == ()

    def test_evidence_references_are_kept(self, workspace: Workspace, manifest: Manifest) -> None:
        first = decision(workspace, "cat /home/user/user.txt")
        entry = claim(workspace, manifest, evidence=[first])
        assert entry.evidence == (first,)

    @pytest.mark.parametrize(
        ("setup", "problem"),
        [
            ("deny", "was not allowed"),
            ("missing", "no evidence record #99"),
            ("checkpoint", "not a guard decision"),
        ],
    )
    def test_evidence_must_be_allowed_guard_decisions(
        self, workspace: Workspace, manifest: Manifest, setup: str, problem: str
    ) -> None:
        if setup == "deny":
            reference = decision(workspace, "nmap 10.10.10.99", verdict="deny")
        elif setup == "checkpoint":
            reference = workspace.record("checkpoint", {}, now=NOW).seq
        else:
            reference = 99
        with pytest.raises(RecordError, match=problem):
            claim(workspace, manifest, evidence=[reference])


class TestArtifact:
    def test_artifact_holding_the_flag_proves_it(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        loot = workspace.root / "loot"
        loot.mkdir()
        content = f"output\n{USER_FLAG}\n".encode()
        (loot / "user.txt").write_bytes(content)
        entry = claim(workspace, manifest, artifact="loot/user.txt")
        assert entry.status is FlagStatus.ARTIFACT_MATCHED
        assert entry.status.value == "artifact-matched"
        assert entry.artifact is not None
        assert entry.artifact.path == "loot/user.txt"
        assert entry.artifact.sha256 == hashlib.sha256(content).hexdigest()

    def test_artifact_without_the_flag_is_refused(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        (workspace.root / "notes.txt").write_text("nothing here", encoding="utf-8")
        with pytest.raises(RecordError, match="does not contain the flag"):
            claim(workspace, manifest, artifact="notes.txt")

    @pytest.mark.parametrize(
        ("artifact", "problem"),
        [
            ("../outside.txt", "inside the engagement"),
            ("/etc/hosts", "inside the engagement"),
            (".ctf/evidence.jsonl", r"\.ctf"),
            ("missing.txt", "cannot read"),
            ("big.bin", "cannot read"),
            ("escape", "symbolic link"),
            ("linked/user.txt", "symbolic link"),
            ("alias.txt", "symbolic link"),
            ("hard.txt", "other hard links"),
            (".", "inside the engagement"),
        ],
    )
    def test_unusable_artifacts_are_refused(
        self, workspace: Workspace, manifest: Manifest, artifact: str, problem: str
    ) -> None:
        (workspace.root.parent / "outside.txt").write_text(USER_FLAG, encoding="utf-8")
        (workspace.root / "escape").symlink_to(workspace.root.parent / "outside.txt")
        loot = workspace.root / "loot"
        loot.mkdir()
        (loot / "user.txt").write_text(USER_FLAG, encoding="utf-8")
        (workspace.root / "linked").symlink_to(loot)
        (workspace.root / "alias.txt").symlink_to(loot / "user.txt")
        (workspace.root / "hard.txt").hardlink_to(workspace.root.parent / "outside.txt")
        (workspace.root / "big.bin").write_bytes(b"x" * (MAX_ARTIFACT_BYTES + 1))
        workspace.record("note", {}, now=NOW)
        with pytest.raises(RecordError, match=problem):
            claim(workspace, manifest, artifact=artifact)

    def test_path_is_stored_as_named_and_normalised(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        (workspace.root / "loot").mkdir()
        (workspace.root / "loot" / "user.txt").write_text(USER_FLAG, encoding="utf-8")
        entry = claim(workspace, manifest, artifact="./loot//user.txt")
        assert entry.artifact is not None
        assert entry.artifact.path == "loot/user.txt"

    def test_state_dir_is_refused_under_any_spelling(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        decision(workspace, f"echo {USER_FLAG}")
        if not (workspace.root / ".CTF").exists():
            pytest.skip("case-sensitive filesystem: .CTF is simply another name")
        with pytest.raises(RecordError, match=r"inside \.ctf/"):
            claim(workspace, manifest, artifact=".CTF/evidence.jsonl")

    def test_a_hard_link_to_the_evidence_log_is_refused(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        decision(workspace, f"echo {USER_FLAG}")
        (workspace.root / "log.txt").hardlink_to(workspace.evidence_path)
        with pytest.raises(RecordError, match="other hard links"):
            claim(workspace, manifest, artifact="log.txt")


class TestOperatorDecisions:
    def test_confirmation_marks_the_flag_platform_verified(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        claim(workspace, manifest)
        entry = confirm_flag(workspace, "F1", note="accepted by HTB", now=NOW)
        assert entry.status is FlagStatus.VERIFIED_PLATFORM
        assert entry.note == "accepted by HTB"
        assert current(workspace) == (entry,)

    def test_latest_operator_decision_wins(self, workspace: Workspace, manifest: Manifest) -> None:
        claim(workspace, manifest)
        assert reject_flag(workspace, "f1", reason="typo", now=NOW).status is FlagStatus.REJECTED
        assert confirm_flag(workspace, "F1", note="", now=NOW).status is (
            FlagStatus.VERIFIED_PLATFORM
        )

    def test_rejection_needs_a_reason(self, workspace: Workspace, manifest: Manifest) -> None:
        claim(workspace, manifest)
        with pytest.raises(RecordError, match="reason"):
            reject_flag(workspace, "F1", reason=" ", now=NOW)

    def test_unknown_flag_is_reported(self, workspace: Workspace) -> None:
        with pytest.raises(RecordError, match="no flag F9"):
            confirm_flag(workspace, "F9", note="", now=NOW)

    def test_find_flag_is_case_insensitive(self, workspace: Workspace, manifest: Manifest) -> None:
        entry = claim(workspace, manifest)
        assert find_flag(current(workspace), "f1") == entry


class TestTamperedLedger:
    @pytest.mark.parametrize(
        ("kind", "data"),
        [
            ("flag.claim", {"value": 7}),
            ("flag.confirm", {"claim": 99, "note": ""}),
            ("flag.reject", {"claim": "F1"}),
        ],
    )
    def test_malformed_flag_records_are_reported(
        self, workspace: Workspace, kind: str, data: dict[str, object]
    ) -> None:
        workspace.record(kind, data, now=NOW)
        with pytest.raises(EvidenceError, match="record 0"):
            current(workspace)


VALID_CLAIM: dict[str, object] = {
    "value": USER_FLAG,
    "challenge": "user",
    "method": "cat",
    "evidence": [],
    "artifact": None,
}


class TestLedgerProjection:
    def test_racing_duplicate_claims_collapse_into_one_flag(self, workspace: Workspace) -> None:
        workspace.record("flag.claim", VALID_CLAIM, now=NOW)
        workspace.record("flag.claim", VALID_CLAIM, now=NOW)
        workspace.record("flag.claim", {**VALID_CLAIM, "value": ROOT_FLAG}, now=NOW)
        entries = current(workspace)
        assert [(entry.id, entry.seq) for entry in entries] == [("F1", 0), ("F2", 2)]
        assert find_flag(entries, "F2").value == ROOT_FLAG

    @pytest.mark.parametrize(
        "changes",
        [
            {"evidence": "12"},
            {"evidence": [True]},
            {"artifact": "loot/user.txt"},
            {"artifact": {"path": "a", "sha256": "abc"}},
            {"challenge": 7},
        ],
    )
    def test_tampered_claim_fields_are_reported(
        self, workspace: Workspace, changes: dict[str, object]
    ) -> None:
        workspace.record("flag.claim", {**VALID_CLAIM, **changes}, now=NOW)
        with pytest.raises(EvidenceError, match=r"record 0 is not a valid flag\.claim"):
            current(workspace)

    def test_tampered_replay_outcome_is_reported(self, workspace: Workspace) -> None:
        workspace.record("flag.claim", VALID_CLAIM, now=NOW)
        replay = {
            "claim": 0,
            "record": 0,
            "outcome": "maybe",
            "exit_code": 0,
            "output_sha256": "0" * 64,
            "output_bytes": 0,
        }
        workspace.record("flag.replay", replay, now=NOW)
        with pytest.raises(EvidenceError, match="record 1"):
            current(workspace)


def test_evidence_must_be_a_list(workspace: Workspace, manifest: Manifest) -> None:
    with pytest.raises(RecordError, match="list of evidence record numbers"):
        claim(workspace, manifest, evidence="3")


def test_text_fields_must_be_text(workspace: Workspace, manifest: Manifest) -> None:
    with pytest.raises(RecordError, match="challenge must be text"):
        claim(workspace, manifest, challenge=["user"])
