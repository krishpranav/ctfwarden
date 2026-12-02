"""Engagement manifest schema (``engagement.toml``).

The manifest is the single source of truth for an engagement: what platform it is on,
which targets are in scope, and the operator's explicit attestation that they are
authorized and that the rules permit AI agents. Nothing in ctfwarden starts without it.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    field_validator,
    model_validator,
)

from ctfwarden.manifest.profiles import PlatformId, PlatformProfile, get_profile
from ctfwarden.scope import Scope, is_public_target

EngagementMode = Literal["solve", "coach"]
"""``solve``: the agent works the targets. ``coach``: the agent advises; the user acts."""
MANIFEST_VERSION = 1
MAX_SCOPE_ENTRIES = 64
MAX_FLAG_FORMATS = 8
MIN_PUBLIC_REASON_LENGTH = 15
NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"


class _Section(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)


class EngagementInfo(_Section):
    name: str = Field(pattern=NAME_PATTERN)
    platform: PlatformId
    mode: EngagementMode = "solve"
    expires_at: AwareDatetime | None = None


class Attestation(_Section):
    authorized: bool = Field(strict=True)
    ai_permitted: bool = Field(strict=True)
    acknowledged_by: str = Field(min_length=1, max_length=100)
    acknowledged_at: AwareDatetime
    rules_url: HttpUrl | None = None

    @field_validator("authorized")
    @classmethod
    def _require_authorized(cls, value: bool) -> bool:
        if not value:
            raise ValueError(
                "authorized must be true: confirm you are authorized to test every target "
                "listed under [scope]"
            )
        return value

    @field_validator("ai_permitted")
    @classmethod
    def _require_ai_permitted(cls, value: bool) -> bool:
        if not value:
            raise ValueError(
                "ai_permitted must be true: confirm the platform or event rules permit AI "
                "agents for this engagement"
            )
        return value


class ScopeConfig(_Section):
    targets: tuple[str, ...] = Field(min_length=1, max_length=MAX_SCOPE_ENTRIES)
    allow_public: bool = False
    public_reason: str = ""

    @field_validator("targets")
    @classmethod
    def _targets_parse(cls, targets: tuple[str, ...]) -> tuple[str, ...]:
        Scope.from_entries(targets)
        return targets

    @model_validator(mode="after")
    def _public_targets_need_justification(self) -> ScopeConfig:
        public = [str(t) for t in self.to_scope().targets if is_public_target(t)]
        if public and not self.allow_public:
            raise ValueError(
                f"public targets ({', '.join(public)}) require allow_public = true and a "
                "public_reason"
            )
        if self.allow_public and len(self.public_reason) < MIN_PUBLIC_REASON_LENGTH:
            raise ValueError(
                "allow_public = true requires a public_reason of at least "
                f"{MIN_PUBLIC_REASON_LENGTH} characters explaining why public targets are in scope"
            )
        return self

    def to_scope(self) -> Scope:
        return Scope.from_entries(self.targets)


class NetworkConfig(_Section):
    vpn_config: Path | None = None


class FlagsConfig(_Section):
    formats: tuple[str, ...] = Field(default=(), max_length=MAX_FLAG_FORMATS)

    @field_validator("formats")
    @classmethod
    def _formats_compile(cls, formats: tuple[str, ...]) -> tuple[str, ...]:
        for index, pattern in enumerate(formats, start=1):
            try:
                re.compile(pattern)
            except re.error as error:
                raise ValueError(
                    f"format #{index} is not a valid regular expression: {error}"
                ) from error
        return formats


class Manifest(_Section):
    version: Literal[1]
    engagement: EngagementInfo
    attestation: Attestation
    scope: ScopeConfig
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    flags: FlagsConfig = Field(default_factory=FlagsConfig)

    @model_validator(mode="after")
    def _event_platforms_link_their_rules(self) -> Manifest:
        if self.profile.requires_rules_url and self.attestation.rules_url is None:
            raise ValueError(
                f"platform {self.engagement.platform!r} requires attestation.rules_url: link the "
                "event rules that permit AI agents"
            )
        return self

    @property
    def profile(self) -> PlatformProfile:
        return get_profile(self.engagement.platform)

    def to_scope(self) -> Scope:
        return self.scope.to_scope()

    def flag_patterns(self) -> tuple[re.Pattern[str], ...]:
        """Manifest formats replace the platform defaults when any are declared."""
        formats = self.flags.formats or self.profile.flag_formats
        return tuple(re.compile(pattern) for pattern in formats)

    def is_expired(self, now: datetime) -> bool:
        expires_at = self.engagement.expires_at
        return expires_at is not None and now >= expires_at
