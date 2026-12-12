"""Bounded, append-only TAB audit reports; never stores raw command output or secrets."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import uuid
from typing import Any

from .orchestrator import ExecutionPlan, plan_digest

_TASK_ID = re.compile(r"^TAB-[0-9]{8}-[0-9]{3}$")
_CHECK_ID = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_STATUSES = {"passed", "failed", "blocked", "skipped", "not-run"}


class ReportError(ValueError):
    """Report data or destination violates the local audit contract."""


@dataclass(frozen=True, slots=True)
class CheckResult:
    check_id: str
    status: str
    summary: str

    def __post_init__(self) -> None:
        if not isinstance(self.check_id, str) or not _CHECK_ID.fullmatch(self.check_id):
            raise ReportError("invalid check identifier")
        if not isinstance(self.status, str) or self.status not in _STATUSES:
            raise ReportError("invalid check status")
        if not isinstance(self.summary, str) or not self.summary or len(self.summary) > 240:
            raise ReportError("check summary must be 1..240 characters")
        if any(ord(char) < 32 and char != chr(9) for char in self.summary):
            raise ReportError("check summary contains control characters")


@dataclass(frozen=True, slots=True)
class AuditReport:
    report_id: str
    created_at: str
    task_id: str
    task_sha256: str
    task_commit: str
    policy_id: str
    plan_sha256: str
    phase: str
    status: str
    approved_checks: tuple[CheckResult, ...]
    local_include_constraints: tuple[str, ...]
    task_include_constraints: tuple[str, ...]
    denied_path_constraints: tuple[str, ...]
    max_changed_files: int
    max_runtime_seconds: int
    max_output_bytes: int
    execution: str = "not-performed"
    goose: str = "not-invoked"
    polling: str = "not-started"
    publication: str = "not-authorized"
    schema: str = "TAB-audit-report-v1"
    base_ref: str = "main"
    base_commit: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.report_id, str) or not re.fullmatch(r"[0-9a-f]{32}", self.report_id):
            raise ReportError("invalid report ID")
        if not isinstance(self.created_at, str) or not self.created_at or len(self.created_at) > 40:
            raise ReportError("invalid report timestamp")
        if any(ord(char) < 32 for char in self.created_at):
            raise ReportError("invalid report timestamp")
        if not isinstance(self.task_id, str) or not _TASK_ID.fullmatch(self.task_id):
            raise ReportError("invalid task ID")
        for value in (self.task_sha256, self.plan_sha256):
            if not isinstance(value, str) or not _SHA.fullmatch(value):
                raise ReportError("invalid report digest")
        if not isinstance(self.task_commit, str) or not re.fullmatch(r"[0-9a-f]{40,64}", self.task_commit):
            raise ReportError("invalid task commit")
        if not isinstance(self.policy_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", self.policy_id):
            raise ReportError("invalid policy ID")
        if (not isinstance(self.base_ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}", self.base_ref)
                or any(part in {"", ".", ".."} for part in self.base_ref.split("/"))):
            raise ReportError("invalid report base ref")
        if self.base_commit is not None and (
            not isinstance(self.base_commit, str) or not re.fullmatch(r"[0-9a-f]{40,64}", self.base_commit)
        ):
            raise ReportError("invalid report base commit")
        if not isinstance(self.phase, str) or self.phase not in {"planned", "claimed", "checks", "publication"}:
            raise ReportError("invalid report phase")
        if not isinstance(self.status, str) or self.status not in {"ready-to-claim", "claimed", "blocked", "passed", "failed"}:
            raise ReportError("invalid report status")
        if self.execution != "not-performed" or self.goose != "not-invoked":
            raise ReportError("this report version cannot attest to task execution or Goose")
        if self.polling != "not-started" or self.publication != "not-authorized":
            raise ReportError("this report version cannot authorize polling or publication")
        if self.schema != "TAB-audit-report-v1":
            raise ReportError("unsupported report schema")
        if not isinstance(self.approved_checks, tuple) or len(self.approved_checks) > 30:
            raise ReportError("check results must be a tuple of at most 30 entries")
        if any(not isinstance(item, CheckResult) for item in self.approved_checks):
            raise ReportError("invalid check result")
        for patterns in (self.local_include_constraints, self.task_include_constraints,
                         self.denied_path_constraints):
            if not isinstance(patterns, tuple) or len(patterns) > 100:
                raise ReportError("scope constraints must be tuples of at most 100 entries")
            for value in patterns:
                if (not isinstance(value, str) or not value or len(value) > 240
                        or value.startswith(("/", "-", chr(92))) or chr(92) in value
                        or any(part in {"", ".", ".."} for part in value.split("/"))):
                    raise ReportError("invalid scope constraint")
        for limit in (self.max_changed_files, self.max_runtime_seconds, self.max_output_bytes):
            if type(limit) is not int or limit < 1:
                raise ReportError("invalid policy limit")

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["approved_checks"] = [asdict(item) for item in self.approved_checks]
        value["local_include_constraints"] = list(self.local_include_constraints)
        value["task_include_constraints"] = list(self.task_include_constraints)
        value["denied_path_constraints"] = list(self.denied_path_constraints)
        return value


def report_from_plan(plan: ExecutionPlan, *, task_commit: str,
                     status: str = "ready-to-claim",
                     checks: tuple[CheckResult, ...] | None = None,
                     base_commit: str | None = None) -> AuditReport:
    """Create a report containing metadata and bounded summaries, never raw output."""
    if checks is None:
        checks = tuple(
            CheckResult(check_id, "not-run", "Not executed by the V1-F report layer")
            for check_id in plan.approved_checks
        )
    if not isinstance(checks, tuple) or any(not isinstance(item, CheckResult) for item in checks):
        raise ReportError("check results must be a tuple of CheckResult values")
    identifiers = [item.check_id for item in checks]
    if len(identifiers) != len(set(identifiers)):
        raise ReportError("check results must have unique identifiers")
    if any(item.check_id not in plan.approved_checks for item in checks):
        raise ReportError("check result is not present in the approved plan")
    return AuditReport(
        report_id=uuid.uuid4().hex,
        created_at=datetime.now(timezone.utc).isoformat(),
        task_id=plan.task_id,
        task_sha256=plan.task_sha256,
        task_commit=task_commit,
        policy_id=plan.policy_id,
        plan_sha256=plan_digest(plan),
        phase="planned",
        status=status,
        approved_checks=checks,
        local_include_constraints=plan.local_include_constraints,
        task_include_constraints=plan.task_include_constraints,
        denied_path_constraints=plan.denied_path_constraints,
        max_changed_files=plan.max_changed_files,
        max_runtime_seconds=plan.max_runtime_seconds,
        max_output_bytes=plan.max_output_bytes,
        base_ref=plan.base_ref,
        base_commit=base_commit,
    )



def report_from_blocked_task(task: dict[str, Any], *, task_sha256: str,
                             task_commit: str, policy: Any) -> AuditReport:
    """Create a non-executing audit record for a task denied by local policy."""
    task_id = task.get("task_id") if isinstance(task, dict) else None
    scope = task.get("scope") if isinstance(task, dict) else None
    if not isinstance(task_id, str) or not isinstance(scope, dict):
        raise ReportError("blocked task metadata is invalid")
    task_include = scope.get("include")
    task_exclude = scope.get("exclude")
    if (not isinstance(task_include, list) or not isinstance(task_exclude, list)
            or any(not isinstance(item, str) for item in (*task_include, *task_exclude))):
        raise ReportError("blocked task scope is invalid")
    blocked_identity = json.dumps(
        {"task_sha256": task_sha256, "policy_id": policy.policy_id, "status": "blocked"},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return AuditReport(
        report_id=uuid.uuid4().hex,
        created_at=datetime.now(timezone.utc).isoformat(),
        task_id=task_id,
        task_sha256=task_sha256,
        task_commit=task_commit,
        policy_id=policy.policy_id,
        plan_sha256=hashlib.sha256(blocked_identity).hexdigest(),
        phase="planned",
        status="blocked",
        approved_checks=tuple(
            CheckResult(check_id, "not-run", "Task blocked by local policy")
            for check_id in policy.required_checks
        ),
        local_include_constraints=policy.allowed_include,
        task_include_constraints=tuple(task_include),
        denied_path_constraints=tuple(dict.fromkeys((*policy.denied_paths, *task_exclude))),
        max_changed_files=policy.max_changed_files,
        max_runtime_seconds=policy.max_runtime_seconds,
        max_output_bytes=policy.max_output_bytes,
        base_ref=task.get("base_ref", "main"),
    )

def write_report(repository: str | Path, report: AuditReport) -> Path:
    """Persist one private, append-only JSON report below the real .git directory."""
    root = Path(repository).expanduser().resolve(strict=True)
    git_dir = root / ".git"
    try:
        info = git_dir.lstat()
    except OSError as exc:
        raise ReportError("repository must have a real .git directory") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ReportError("repository must have a real .git directory")
    if not hasattr(os, "getuid") or info.st_uid != os.getuid():
        raise ReportError("Git metadata must be owned by the current user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ReportError("Git metadata must not be group/world writable")

    directory = git_dir / "tab-reports"
    try:
        directory.mkdir(mode=0o700, exist_ok=True)
        directory_info = directory.lstat()
    except OSError as exc:
        raise ReportError("private report directory is unavailable") from exc
    if (not stat.S_ISDIR(directory_info.st_mode) or stat.S_ISLNK(directory_info.st_mode)
            or directory_info.st_uid != os.getuid() or directory_info.st_mode & 0o077):
        raise ReportError("report directory must be a user-owned private directory (0700)")

    payload = (json.dumps(report.to_dict(), ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")) + chr(10)).encode("utf-8")
    if len(payload) > 65536:
        raise ReportError("audit report exceeds 64 KiB")
    destination = directory / f"{report.task_id}.{report.report_id}.json"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(destination, flags, 0o600)
    except OSError as exc:
        raise ReportError("report could not be created exclusively") from exc
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        try:
            destination.unlink()
        except OSError:
            pass
        raise ReportError("report write failed") from exc
    return destination
