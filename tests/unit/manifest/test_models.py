"""Tests for the engagement manifest schema."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from ctfwarden.manifest.models import Manifest

DataFactory = Callable[..., dict[str, Any]]


def validate(data: dict[str, Any]) -> Manifest:
    return Manifest.model_validate(data)


def test_valid_manifest_parses(manifest_data: DataFactory) -> None:
    manifest = validate(manifest_data())
    assert manifest.engagement.name == "lame"
    assert manifest.engagement.mode == "solve"
    assert manifest.to_scope().allows_host("box.htb")


class TestAttestation:
    @pytest.mark.parametrize("field", ["authorized", "ai_permitted"])
    def test_false_attestation_is_rejected(self, manifest_data: DataFactory, field: str) -> None:
        with pytest.raises(ValidationError, match=f"{field} must be true"):
            validate(manifest_data({f"attestation.{field}": False}))

    @pytest.mark.parametrize("field", ["authorized", "ai_permitted"])
    def test_attestation_must_be_a_real_boolean(
        self, manifest_data: DataFactory, field: str
    ) -> None:
        with pytest.raises(ValidationError):
            validate(manifest_data({f"attestation.{field}": "yes"}))

    def test_missing_attestation_is_rejected(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="attestation"):
            validate(manifest_data(remove=("attestation",)))

    def test_naive_acknowledgement_time_is_rejected(self, manifest_data: DataFactory) -> None:
        naive = datetime(2026, 12, 2, 12, 0)
        with pytest.raises(ValidationError, match="timezone"):
            validate(manifest_data({"attestation.acknowledged_at": naive}))

    def test_event_platform_requires_rules_url(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="rules_url"):
            validate(manifest_data({"engagement.platform": "htb-ctf-event"}))

    def test_event_platform_with_rules_url_is_accepted(self, manifest_data: DataFactory) -> None:
        manifest = validate(
            manifest_data(
                {
                    "engagement.platform": "ctfd-event",
                    "attestation.rules_url": "https://ctf.example.org/rules",
                }
            )
        )
        assert str(manifest.attestation.rules_url) == "https://ctf.example.org/rules"


class TestScopeValidation:
    def test_invalid_target_reports_its_entry(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="scope entry #1"):
            validate(manifest_data({"scope.targets": ["127.0.0.1"]}))

    def test_empty_targets_are_rejected(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError):
            validate(manifest_data({"scope.targets": []}))

    def test_too_many_targets_are_rejected(self, manifest_data: DataFactory) -> None:
        targets = [f"10.10.11.{i}" for i in range(1, 66)]
        with pytest.raises(ValidationError):
            validate(manifest_data({"scope.targets": targets}))

    def test_public_target_requires_allow_public(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="allow_public"):
            validate(manifest_data({"scope.targets": ["8.8.8.8"]}))

    def test_allow_public_requires_a_reason(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="public_reason"):
            validate(manifest_data({"scope.targets": ["8.8.8.8"], "scope.allow_public": True}))

    def test_public_target_with_reason_is_accepted(self, manifest_data: DataFactory) -> None:
        manifest = validate(
            manifest_data(
                {
                    "scope.targets": ["203.0.113.10"],
                    "scope.allow_public": True,
                    "scope.public_reason": "CTFd event hosts challenges on public infrastructure",
                }
            )
        )
        assert manifest.scope.allow_public


class TestFlagFormats:
    def test_profile_defaults_are_used(self, manifest_data: DataFactory) -> None:
        patterns = validate(manifest_data()).flag_patterns()
        assert any(p.search("HTB{abc}") for p in patterns)
        assert any(p.search("0123456789abcdef0123456789abcdef") for p in patterns)

    def test_custom_formats_replace_defaults(self, manifest_data: DataFactory) -> None:
        patterns = validate(manifest_data({"flags.formats": [r"FLAG\{[a-z]+\}"]})).flag_patterns()
        assert any(p.search("FLAG{abc}") for p in patterns)
        assert not any(p.search("HTB{abc}") for p in patterns)

    def test_invalid_regex_is_rejected(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="not a valid regular expression"):
            validate(manifest_data({"flags.formats": ["(unclosed"]}))


class TestEngagement:
    def test_coach_mode_is_accepted(self, manifest_data: DataFactory) -> None:
        assert validate(manifest_data({"engagement.mode": "coach"})).engagement.mode == "coach"

    def test_unknown_platform_is_rejected(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="platform"):
            validate(manifest_data({"engagement.platform": "hackerrank"}))

    @pytest.mark.parametrize("name", ["", "has space", "../escape", "-leading", "x" * 65])
    def test_invalid_names_are_rejected(self, manifest_data: DataFactory, name: str) -> None:
        with pytest.raises(ValidationError, match="name"):
            validate(manifest_data({"engagement.name": name}))

    def test_expiry(self, manifest_data: DataFactory) -> None:
        deadline = datetime(2026, 12, 3, tzinfo=UTC)
        manifest = validate(manifest_data({"engagement.expires_at": deadline}))
        assert not manifest.is_expired(deadline - timedelta(seconds=1))
        assert manifest.is_expired(deadline)

    def test_no_expiry_never_expires(self, manifest_data: DataFactory) -> None:
        assert not validate(manifest_data()).is_expired(datetime(2999, 1, 1, tzinfo=UTC))


class TestStrictness:
    def test_unknown_key_is_rejected(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="Extra inputs"):
            validate(manifest_data({"engagement.colour": "red"}))

    def test_unsupported_version_is_rejected(self, manifest_data: DataFactory) -> None:
        with pytest.raises(ValidationError, match="version"):
            validate(manifest_data({"version": 2}))

    def test_manifest_is_immutable(self, manifest_data: DataFactory) -> None:
        manifest = validate(manifest_data())
        with pytest.raises(ValidationError):
            manifest.version = 2  # type: ignore[misc, assignment]
