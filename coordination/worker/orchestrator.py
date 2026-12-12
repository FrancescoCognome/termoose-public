"""TAB V1-E planning layer.

This module evaluates an already validated task against a trusted local policy.
It does not fetch, claim, execute commands, create workspaces, invoke Goose,
publish branches, or contact GitHub.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Any

from .core import TaskValidationError, validate_task
from .policy import LocalPolicy, path_is_allowed, patterns_may_overlap


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class PlanningError(ValueError):
    """Task cannot be planned under the independent local policy."""


@dataclass(frozen=True, slots=True)
class ExecutionPlan:
    task_id: str
    task_sha256: str
    policy_id: str
    approved_checks: tuple[str, ...]
    local_include_constraints: tuple[str, ...]
    task_include_constraints: tuple[str, ...]
    denied_path_constraints: tuple[str, ...]
    max_changed_files: int
    max_runtime_seconds: int
    max_output_bytes: int
    execution: str = "not-performed"
    goose: str = "not-invoked"
    publication: str = "not-authorized"
    polling: str = "not-started"
    base_ref: str = "main"

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        for key in ("approved_checks", "local_include_constraints",
                    "task_include_constraints", "denied_path_constraints"):
            value[key] = list(value[key])
        return value


def plan_task(task: Any, *, task_sha256: str, policy: LocalPolicy) -> ExecutionPlan:
    """Create a deterministic plan; remote task fields can only narrow policy."""
    if not isinstance(task_sha256, str) or not _SHA256_RE.fullmatch(task_sha256):
        raise PlanningError("task_sha256 must be a full lowercase SHA-256 digest")
    try:
        validated = validate_task(task)
    except TaskValidationError as exc:
        raise PlanningError("task failed contract validation") from exc

    requested = tuple(validated["requested_checks"])
    unknown_checks = sorted(set(requested) - set(policy.allowed_checks))
    if unknown_checks:
        raise PlanningError("task requests checks outside the local allowlist")

    base_ref = validated.get("base_ref", "main")
    if base_ref not in policy.allowed_base_refs:
        raise PlanningError("task base_ref is outside the local base-ref allowlist")

    scope = validated["scope"]
    task_include = tuple(scope["include"])
    task_exclude = tuple(scope["exclude"])
    if not task_include:
        raise PlanningError("task scope.include must not be empty")
    if not any(
        patterns_may_overlap(local_pattern, task_pattern)
        for local_pattern in policy.allowed_include
        for task_pattern in task_include
    ):
        raise PlanningError("task scope has no possible overlap with local include policy")

    return ExecutionPlan(
        task_id=validated["task_id"],
        task_sha256=task_sha256,
        policy_id=policy.policy_id,
        approved_checks=tuple(
            check for check in policy.allowed_checks
            if check in set(policy.required_checks) | set(requested)
        ),
        local_include_constraints=policy.allowed_include,
        task_include_constraints=task_include,
        denied_path_constraints=tuple(dict.fromkeys((*policy.denied_paths, *task_exclude))),
        max_changed_files=policy.max_changed_files,
        max_runtime_seconds=policy.max_runtime_seconds,
        max_output_bytes=policy.max_output_bytes,
        base_ref=base_ref,
    )


def plan_digest(plan: ExecutionPlan) -> str:
    """Hash the canonical plan representation for audit/report correlation."""
    encoded = json.dumps(plan.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_changed_paths(paths: list[str], *, plan: ExecutionPlan,
                           policy: LocalPolicy, task: dict[str, Any],
                           task_sha256: str, allow_empty: bool = False) -> None:
    """Fail closed if a diff exceeds local/task scope; require paths unless explicitly checking an empty workspace."""
    if type(allow_empty) is not bool:
        raise PlanningError("allow_empty must be a boolean")
    if not isinstance(task_sha256, str) or task_sha256 != plan.task_sha256:
        raise PlanningError("task digest does not match the approved plan")
    if not isinstance(paths, list) or (not paths and not allow_empty):
        raise PlanningError("empty or invalid changed-path list")
    if len(paths) > plan.max_changed_files:
        raise PlanningError("changed-file count exceeds local policy")
    try:
        validated = validate_task(task)
    except TaskValidationError as exc:
        raise PlanningError("task failed contract validation") from exc
    if plan.task_id != validated["task_id"] or plan.policy_id != policy.policy_id:
        raise PlanningError("plan, task and local policy do not match")
    expected_base_ref = validated.get("base_ref", "main")
    if plan.base_ref != expected_base_ref or plan.base_ref not in policy.allowed_base_refs:
        raise PlanningError("plan base ref does not match the task and local allowlist")
    if plan.local_include_constraints != policy.allowed_include:
        raise PlanningError("plan local scope does not match current policy")
    if (
        plan.max_changed_files != policy.max_changed_files
        or plan.max_runtime_seconds != policy.max_runtime_seconds
        or plan.max_output_bytes != policy.max_output_bytes
    ):
        raise PlanningError("plan limits do not match current policy")
    scope = validated["scope"]
    if tuple(scope["include"]) != plan.task_include_constraints:
        raise PlanningError("plan task scope does not match validated task")
    expected_denied = tuple(dict.fromkeys((*policy.denied_paths, *scope["exclude"])))
    if expected_denied != plan.denied_path_constraints:
        raise PlanningError("plan exclusions do not match validated task and policy")
    for path in paths:
        if not path_is_allowed(
            path, policy=policy,
            task_include=tuple(scope["include"]),
            task_exclude=tuple(scope["exclude"]),
        ):
            raise PlanningError("changed path is outside the effective local/task scope")
