"""Independent local policy primitives for TAB planning.

Policy objects are supplied by the trusted local caller. They are never
constructed from task fields or loaded from the task repository.
"""
from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import re


_POLICY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _validate_patterns(name: str, patterns: tuple[str, ...], *, required: bool) -> None:
    if not isinstance(patterns, tuple) or (required and not patterns):
        raise ValueError(f"{name} must be a non-empty tuple" if required else f"{name} must be a tuple")
    if len(patterns) > 100:
        raise ValueError(f"{name} has too many patterns")
    for pattern in patterns:
        if (
            not isinstance(pattern, str) or not pattern or len(pattern) > 240
            or pattern.startswith(("/", "-", chr(92))) or chr(92) in pattern
            or any(ord(char) < 32 or ord(char) == 127 for char in pattern)
            or any(part in {"", ".", ".."} for part in pattern.split("/"))
        ):
            raise ValueError(f"{name} contains an unsafe repository-relative pattern")


def _literal_pattern_prefix(pattern: str) -> tuple[str, ...]:
    """Return fixed path segments before the first glob metacharacter."""
    prefix = []
    for segment in pattern.split("/"):
        if any(marker in segment for marker in "*?["):
            break
        prefix.append(segment)
    return tuple(prefix)


def patterns_may_overlap(left: str, right: str) -> bool:
    """Conservatively reject only patterns whose fixed prefixes cannot intersect."""
    left_prefix = _literal_pattern_prefix(left)
    right_prefix = _literal_pattern_prefix(right)
    return all(a == b for a, b in zip(left_prefix, right_prefix))


@dataclass(frozen=True, slots=True)
class LocalPolicy:
    """Immutable capabilities and resource ceilings supplied outside the task."""

    policy_id: str
    allowed_checks: tuple[str, ...]
    allowed_include: tuple[str, ...]
    required_checks: tuple[str, ...]
    denied_paths: tuple[str, ...] = ()
    max_changed_files: int = 50
    max_runtime_seconds: int = 300
    max_output_bytes: int = 1_048_576
    allowed_base_refs: tuple[str, ...] = ("main",)
    allow_publication: bool = False
    allow_goose_execution: bool = False
    expected_android_user_id: int | None = None
    max_goose_turns: int = 8

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not _POLICY_ID_RE.fullmatch(self.policy_id):
            raise ValueError("invalid local policy_id")
        if not isinstance(self.allowed_checks, tuple) or len(self.allowed_checks) > 30:
            raise ValueError("allowed_checks must be a tuple of at most 30 entries")
        for check in self.allowed_checks:
            if not isinstance(check, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", check):
                raise ValueError("invalid local check identifier")
        if len(set(self.allowed_checks)) != len(self.allowed_checks):
            raise ValueError("duplicate local check identifier")
        if not isinstance(self.required_checks, tuple) or not self.required_checks:
            raise ValueError("required_checks must be a non-empty tuple")
        if any(check not in self.allowed_checks for check in self.required_checks):
            raise ValueError("required_checks must be a subset of allowed_checks")
        if len(set(self.required_checks)) != len(self.required_checks):
            raise ValueError("duplicate required check identifier")
        _validate_patterns("allowed_include", self.allowed_include, required=True)
        _validate_patterns("denied_paths", self.denied_paths, required=False)
        if type(self.max_changed_files) is not int or not 1 <= self.max_changed_files <= 500:
            raise ValueError("max_changed_files must be an integer in 1..500")
        if type(self.max_runtime_seconds) is not int or not 1 <= self.max_runtime_seconds <= 3600:
            raise ValueError("max_runtime_seconds must be an integer in 1..3600")
        if type(self.max_output_bytes) is not int or not 1024 <= self.max_output_bytes <= 10_485_760:
            raise ValueError("max_output_bytes must be an integer in 1024..10485760")
        if (not isinstance(self.allowed_base_refs, tuple) or not self.allowed_base_refs
                or len(self.allowed_base_refs) > 20):
            raise ValueError("allowed_base_refs must be a non-empty tuple of at most 20 refs")
        for ref in self.allowed_base_refs:
            if (not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}", ref)
                    or any(part in {"", ".", ".."} for part in ref.split("/"))):
                raise ValueError("allowed_base_refs contains an unsafe Git ref")
        if len(set(self.allowed_base_refs)) != len(self.allowed_base_refs):
            raise ValueError("allowed_base_refs contains duplicates")
        if type(self.allow_publication) is not bool:
            raise ValueError("allow_publication must be a boolean")
        if type(self.allow_goose_execution) is not bool:
            raise ValueError("allow_goose_execution must be a boolean")
        if self.expected_android_user_id is not None and (
            type(self.expected_android_user_id) is not int
            or self.expected_android_user_id != 0
        ):
            raise ValueError("expected_android_user_id must be 0 (primary Android user) or null")
        if self.allow_goose_execution and self.expected_android_user_id != 0:
            raise ValueError("Goose execution requires expected_android_user_id=0 in local policy")
        if type(self.max_goose_turns) is not int or not 1 <= self.max_goose_turns <= 50:
            raise ValueError("max_goose_turns must be an integer in 1..50")


def path_is_allowed(path: str, *, policy: LocalPolicy, task_include: tuple[str, ...],
                    task_exclude: tuple[str, ...]) -> bool:
    """A path must satisfy BOTH include sets; either exclusion denies it."""
    if (
        not isinstance(path, str) or not path or path.startswith("/")
        or chr(92) in path or any(ord(char) < 32 or ord(char) == 127 for char in path)
    ):
        return False
    if any(part in {"", ".", ".."} for part in path.split("/")):
        return False
    if not any(fnmatch.fnmatchcase(path, pattern) for pattern in policy.allowed_include):
        return False
    if not any(fnmatch.fnmatchcase(path, pattern) for pattern in task_include):
        return False
    if any(fnmatch.fnmatchcase(path, pattern) for pattern in policy.denied_paths):
        return False
    if any(fnmatch.fnmatchcase(path, pattern) for pattern in task_exclude):
        return False
    return True
