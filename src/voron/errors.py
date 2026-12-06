"""Typed platform errors.

Errors are intentionally explicit so the Kafka consumer can route malformed
or out-of-policy events to a dead-letter topic without guessing.
"""
from __future__ import annotations


class PlatformError(Exception):
    """Base class for expected platform failures."""


class ConfigurationError(PlatformError):
    """Invalid or incomplete configuration."""


class RuleCompilationError(PlatformError):
    """YARA rules could not be compiled."""


class FragmentError(PlatformError):
    """A fragment could not be resolved safely."""


class FragmentNotFoundError(FragmentError):
    """The referenced fragment does not exist."""


class FragmentTooLargeError(FragmentError):
    """The referenced fragment exceeds the configured byte cap."""


class FragmentOutsideAuthorizedDirError(FragmentError):
    """A fragment path escaped the authorized input directory."""


class Sha256MismatchError(PlatformError):
    """The declared artifact hash does not match the bytes on disk."""


class EventValidationError(PlatformError):
    """The event envelope or payload is invalid."""
