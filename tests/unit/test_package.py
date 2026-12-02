"""Package metadata and the shared error hierarchy."""

import importlib.metadata
import inspect

import pytest

import ctfwarden
from ctfwarden import errors

ERROR_TYPES: list[type[object]] = [
    member
    for _, member in inspect.getmembers(errors, inspect.isclass)
    if member.__module__ == errors.__name__ and member is not errors.CtfwardenError
]


def test_version_matches_the_installed_distribution() -> None:
    assert ctfwarden.__version__ == importlib.metadata.version("ctfwarden")


def test_errors_module_defines_error_types() -> None:
    assert ERROR_TYPES


@pytest.mark.parametrize("error_type", ERROR_TYPES, ids=lambda error_type: error_type.__name__)
def test_every_error_is_a_ctfwarden_error(error_type: type[object]) -> None:
    # The CLI and the guard catch CtfwardenError to turn failures into clear messages.
    assert issubclass(error_type, errors.CtfwardenError)
