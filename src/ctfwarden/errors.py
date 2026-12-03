"""Exception hierarchy. Every message is written for the person running ctfwarden."""


class CtfwardenError(Exception):
    """Base class for all ctfwarden errors; ``str(error)`` is user-facing."""


class ScopeError(CtfwardenError, ValueError):
    """A scope entry or scope definition is invalid.

    Subclasses ``ValueError`` so pydantic field validators report it as a validation error.
    """


class ManifestError(CtfwardenError):
    """The engagement manifest is missing, unreadable or invalid."""


class FileWriteError(CtfwardenError):
    """A private file (manifest, state, evidence) could not be written."""


class StateError(CtfwardenError):
    """Engagement workspace state under ``.ctf/`` is unreadable or invalid."""


class HookPayloadError(CtfwardenError):
    """A client hook payload does not have the documented shape."""


class EvidenceError(CtfwardenError):
    """The evidence log cannot be read, extended, or trusted."""


class RecordError(CtfwardenError, ValueError):
    """A checkpoint, flag claim or operator decision is invalid or refers to nothing."""


class OperatorError(CtfwardenError):
    """An operator-only action was not run interactively, or was not confirmed."""
