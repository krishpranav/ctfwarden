"""Public hostnames need the same explicit justification as public IP addresses."""

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from ctfwarden.manifest.models import Manifest

DataFactory = Callable[..., dict[str, Any]]
REASON = "CTFd event hosts challenges on public infrastructure"


def test_public_hostname_requires_allow_public(manifest_data: DataFactory) -> None:
    with pytest.raises(ValidationError, match=r"chall\.example\.org.*allow_public"):
        Manifest.model_validate(manifest_data({"scope.targets": ["chall.example.org:31337"]}))


def test_public_hostname_with_reason_is_accepted(manifest_data: DataFactory) -> None:
    data = manifest_data(
        {
            "scope.targets": ["chall.example.org:31337"],
            "scope.allow_public": True,
            "scope.public_reason": REASON,
        }
    )
    assert Manifest.model_validate(data).scope.allow_public


def test_lab_hostnames_need_no_justification(manifest_data: DataFactory) -> None:
    data = manifest_data({"scope.targets": ["box.htb", "*.corp.thm", "dc01", "web.lab"]})
    assert not Manifest.model_validate(data).scope.allow_public
