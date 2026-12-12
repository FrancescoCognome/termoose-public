"""Trusted, read-only static checks for TAB workspace snapshots.

This registry never executes repository code, shell commands, task scripts, hooks,
or external check programs. It parses bounded Python/JSON source only.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import io
import json
import os
import math
import re
from pathlib import Path, PurePosixPath
import stat
import tokenize
from typing import Any

from .orchestrator import ExecutionPlan, PlanningError, validate_changed_paths
from .policy import LocalPolicy
from .report import AuditReport, CheckResult, ReportError, report_from_plan, write_report
from .workspace import WorkspaceDiff, WorkspaceError, WorkspaceReceipt, inspect_workspace_changes

_MAX_SOURCE_FILE = 1 * 1024 * 1024
_MAX_SYNTAX_BYTES = 10 * 1024 * 1024
_SUPPORTED_CHECKS = {"workspace-integrity", "path-scope", "secret-scan", "python-syntax", "json-syntax"}
_SECRET_RULES = (
    ("private-key", re.compile(
        rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
        rb"[\r\n]+[A-Za-z0-9+/=\r\n]{32,}?"
        rb"[\r\n]+-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
    )),
    ("aws-access-key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("aws-secret-key", re.compile(rb"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})")),
    ("github-pat", re.compile(rb"(?i)github_pat_[A-Za-z0-9_]{20,}")),
    ("github-token", re.compile(rb"(?i)gh[pousr]_[A-Za-z0-9]{20,}")),
    ("openai-api-key", re.compile(rb"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("anthropic-api-key", re.compile(rb"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("npm-token", re.compile(rb"npm_[A-Za-z0-9]{36}")),
    ("slack-token", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("stripe-live-key", re.compile(rb"(?i)(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("twilio-api-key", re.compile(rb"SK[0-9a-fA-F]{32}")),
    ("jwt", re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("credential-assignment", re.compile(
        rb"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|secret)\s*[:=]\s*['\"]([^'\"\r\n]{16,})['\"]"
    )),
)
_HIGH_ENTROPY_TOKEN = re.compile(rb"[A-Za-z0-9_+/=-]{32,256}")
_PLACEHOLDER = re.compile(rb"(?i)(?:example|placeholder|changeme|your[_-]|replace[_-]?me|dummy|fake[_-]|test[_-]|xxx)")


class StaticCheckError(RuntimeError):
    """Trusted static checks could not safely process the workspace."""


@dataclass(frozen=True, slots=True)
class SecretFinding:
    path: str
    line: int
    rule_id: str


@dataclass(frozen=True, slots=True)
class SecretCandidate:
    """Redacted metadata for a high-entropy candidate; never contains candidate bytes."""
    path: str
    line: int
    length: int
    entropy_bits: float
    character_classes: tuple[str, ...]
    credential_context: bool
    documentation_context: bool
    classification: str


@dataclass(frozen=True, slots=True)
class StaticCheckReceipt:
    diff: WorkspaceDiff | None
    report: AuditReport
    report_path: str | None = None
    secret_findings: tuple[SecretFinding, ...] = ()


def _duplicate_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON key")
        value[key] = item
    return value


def _reject_json_constant(_: str) -> None:
    raise ValueError("non-standard JSON constant")


def check_python_syntax_payloads(files: list[tuple[str, bytes]]) -> CheckResult:
    """Apply the V1-J Python parser to already safely-read repository bytes."""
    sources = [(path, payload) for path, payload in files if path.endswith(".py")]
    total = 0
    try:
        for path, payload in sources:
            if not isinstance(payload, bytes) or len(payload) > _MAX_SOURCE_FILE:
                raise StaticCheckError("Python source exceeds the per-file bound")
            total += len(payload)
            if total > _MAX_SYNTAX_BYTES:
                raise StaticCheckError("Python sources exceed the aggregate parser bound")
            encoding, _ = tokenize.detect_encoding(io.BytesIO(payload).readline)
            compile(payload.decode(encoding, errors="strict"), path, "exec", dont_inherit=True, optimize=0)
    except (StaticCheckError, SyntaxError, UnicodeError, LookupError, ValueError, RecursionError):
        return CheckResult("python-syntax", "failed", "Python syntax validation failed or exceeded its bounded input")
    return CheckResult("python-syntax", "passed", f"Python syntax checked for {len(sources)} file(s)")


def check_json_syntax_payloads(files: list[tuple[str, bytes]]) -> CheckResult:
    """Apply the V1-J strict JSON parser to already safely-read repository bytes."""
    sources = [(path, payload) for path, payload in files if path.endswith(".json")]
    total = 0
    try:
        for path, payload in sources:
            if not isinstance(payload, bytes) or len(payload) > _MAX_SOURCE_FILE:
                raise StaticCheckError("JSON source exceeds the per-file bound")
            total += len(payload)
            if total > _MAX_SYNTAX_BYTES:
                raise StaticCheckError("JSON sources exceed the aggregate parser bound")
            json.loads(
                payload.decode("utf-8", errors="strict"),
                object_pairs_hook=_duplicate_json_pairs,
                parse_constant=_reject_json_constant,
            )
    except (StaticCheckError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError):
        return CheckResult("json-syntax", "failed", "JSON syntax validation failed or exceeded its bounded input")
    return CheckResult("json-syntax", "passed", f"JSON syntax checked for {len(sources)} file(s)")


_CREDENTIAL_ASSIGNMENT_CONTEXT = re.compile(
    r"(?i)(?:api[_-]?(?:key|token)|access[_-]?token|client[_-]?secret|password|"
    r"credential|authorization|bearer|private[_ -]?key|secret)\s*(?:[:=]|\bis\b)"
)
_REFERENCE_FIELD_CONTEXT = re.compile(
    r"(?i)\b(?:path|file|url|uri|branch|tag|ref|revision|commit|sha(?:1|256)?|"
    r"hash|digest|checksum|fingerprint|repository|repo|endpoint|artifact)\b\s*[:=]"
)
_FIXTURE_ASSIGNMENT_CONTEXT = re.compile(
    r"(?i)\b(?:fixture|synthetic|dummy|fake|sample|"
    r"expected[_-]?(?:id|ref|sha|hash|value)|test[_-]?(?:id|ref|sha|hash|value))\s*[:=]"
)
_DOCUMENTATION_ASSIGNMENT_CONTEXT = re.compile(
    r"(?i)\b(?:sample|example|documentation)[_-](?:digest|hash|checksum|fingerprint|ref|sha|id|value)\s*[:=]"
)
_URL_CONTEXT = re.compile(r"(?i)(?:https?|ssh|git)://|git@[A-Za-z0-9.-]+:")
_BRANCH_LIST_ITEM = re.compile(r"^\s*-\s*['\"]?[A-Za-z0-9._/*?@!+=:-]{7,}['\"]?\s*(?:#.*)?$")
_PATH_PREFIX = re.compile(
    r"(?i)(?:^|[\s'\"(])(?:\.{0,2}/|(?:archive|config|coordination|deployment|deps|docs|scripts|src|tests)/)"
)

_IDENTIFIER_FIELD_CONTEXT = re.compile(
    r"(?i)\b(?:commit|sha(?:1|256)?|object|tree|blob)\b\s*[:=]"
)


def _candidate_in_assignment_value(
    line: str, candidate_start: int, candidate_end: int, pattern: re.Pattern[str],
) -> bool:
    """Return true only when the candidate lies inside a recognized field value."""
    for match in pattern.finditer(line):
        cursor = match.end()
        while cursor < len(line) and line[cursor].isspace():
            cursor += 1
        quote = line[cursor] if cursor < len(line) and line[cursor] in {"'", '"'} else None
        if quote is not None:
            value_start = cursor + 1
            value_end = line.find(quote, value_start)
            if value_end < 0:
                value_end = len(line)
        else:
            value_start = cursor
            delimiter = re.search(r"[\s,;\]\}#]", line[value_start:])
            value_end = value_start + delimiter.start() if delimiter else len(line)
        if value_start <= candidate_start and candidate_end <= value_end:
            return True
    return False



def _entropy_candidate_classification(
    path: str, payload: bytes, start: int, end: int,
) -> tuple[str, bool, bool]:
    """Classify a high-entropy span from its immediate syntax, never its value."""
    line_start = payload.rfind(b"\n", 0, start) + 1
    line_end = payload.find(b"\n", end)
    if line_end < 0:
        line_end = len(payload)
    line = payload[line_start:line_end].decode("utf-8", "replace")
    candidate_start = len(payload[line_start:start].decode("utf-8", "replace"))
    candidate_end = len(payload[line_start:end].decode("utf-8", "replace"))
    candidate = line[candidate_start:candidate_end]
    lowered_path = path.casefold()
    credential = _candidate_in_assignment_value(
        line, candidate_start, candidate_end, _CREDENTIAL_ASSIGNMENT_CONTEXT
    )
    if credential:
        return "credential-context", True, False

    for url_match in _URL_CONTEXT.finditer(line):
        url_end_match = re.search(r"""[\s"'<>)]""", line[url_match.start():])
        url_end = (url_match.start() + url_end_match.start()
                   if url_end_match else len(line))
        if url_match.start() <= candidate_start < url_end:
            return "repository-reference", False, True

    if _BRANCH_LIST_ITEM.match(line):
        preceding = payload[:line_start].splitlines()[-6:]
        if any(re.match(rb"^\s*(?:branches|tags)\s*:\s*(?:#.*)?$", item, re.I)
               for item in preceding):
            return "git-reference", False, True

    if _candidate_in_assignment_value(line, candidate_start, candidate_end, _REFERENCE_FIELD_CONTEXT):
        return "repository-reference", False, True

    if (("/" in candidate or "." in candidate)
            and (_PATH_PREFIX.search(line)
                 or re.search(r"\]\(\s*[^)]*$", line[:candidate_start])
                 or re.search(r"(?i)\b(?:path|file|source|repository|repo)\b", line))):
        return "repository-reference", False, True

    if (7 <= len(candidate) <= 64
            and re.fullmatch(r"[0-9a-fA-F]+", candidate)
            and _candidate_in_assignment_value(
                line, candidate_start, candidate_end, _IDENTIFIER_FIELD_CONTEXT
            )):
        return "git-identifier", False, True

    if _candidate_in_assignment_value(
        line, candidate_start, candidate_end, _DOCUMENTATION_ASSIGNMENT_CONTEXT
    ):
        return "documentation-or-fixture-context", False, True

    if (("test" in lowered_path or "smoke" in lowered_path)
            and _candidate_in_assignment_value(
                line, candidate_start, candidate_end, _FIXTURE_ASSIGNMENT_CONTEXT
            )):
        return "synthetic-fixture", False, True

    return "ambiguous-context", False, False


def scan_secret_payloads(files: list[tuple[str, bytes]]) -> tuple[SecretFinding, ...]:
    """Apply the V1-M redacted pattern and entropy scanner to safely-read bytes."""
    findings: set[SecretFinding] = set()
    total = 0
    for path, payload in files:
        if not isinstance(path, str) or not isinstance(payload, bytes):
            raise StaticCheckError("secret scan input is malformed")
        if len(payload) > _MAX_SOURCE_FILE:
            raise StaticCheckError("secret scan file exceeds the per-file bound")
        total += len(payload)
        if total > _MAX_SYNTAX_BYTES:
            raise StaticCheckError("secret scan input exceeds the aggregate bound")
        if b"\x00" in payload:
            continue
        for rule_id, pattern in _SECRET_RULES:
            for match in pattern.finditer(payload):
                candidate = match.group(1) if rule_id in {"aws-secret-key", "credential-assignment"} else match.group(0)
                if _PLACEHOLDER.search(candidate):
                    continue
                line = payload.count(b"\n", 0, match.start()) + 1
                findings.add(SecretFinding(path, line, rule_id))
                if len(findings) >= 100:
                    return tuple(sorted(findings, key=lambda item: (item.path, item.line, item.rule_id)))
        for match in _HIGH_ENTROPY_TOKEN.finditer(payload):
            candidate = match.group(0)
            if _PLACEHOLDER.search(candidate):
                continue
            if b"tab-workspaces/" in candidate or b"/tmp/" in candidate:
                continue
            if len(candidate) in {40, 64, 128} and re.fullmatch(rb"[0-9a-fA-F]+", candidate):
                continue
            if _shannon_entropy(candidate) >= 4.3:
                classification, _credential, _structural = _entropy_candidate_classification(
                    path, payload, match.start(), match.end()
                )
                if classification in {
                    "repository-reference", "git-reference", "git-identifier", "synthetic-fixture",
                    "documentation-or-fixture-context",
                }:
                    continue
                line = payload.count(b"\n", 0, match.start()) + 1
                findings.add(SecretFinding(path, line, "high-entropy-token"))
                if len(findings) >= 100:
                    return tuple(sorted(findings, key=lambda item: (item.path, item.line, item.rule_id)))
    return tuple(sorted(findings, key=lambda item: (item.path, item.line, item.rule_id)))


def triage_high_entropy_payloads(
    files: list[tuple[str, bytes]], *, max_candidates: int = 500,
) -> tuple[SecretCandidate, ...]:
    """Classify entropy candidates using nearby context without returning token values."""
    if type(max_candidates) is not int or not 1 <= max_candidates <= 2000:
        raise StaticCheckError("secret triage candidate limit is outside the hard bound")
    candidates: list[SecretCandidate] = []
    total = 0
    for path, payload in files:
        if not isinstance(path, str) or not isinstance(payload, bytes):
            raise StaticCheckError("secret triage input is malformed")
        if len(payload) > _MAX_SOURCE_FILE:
            raise StaticCheckError("secret triage file exceeds the per-file bound")
        total += len(payload)
        if total > _MAX_SYNTAX_BYTES:
            raise StaticCheckError("secret triage input exceeds the aggregate bound")
        if b"\x00" in payload:
            continue
        for match in _HIGH_ENTROPY_TOKEN.finditer(payload):
            candidate = match.group(0)
            if _PLACEHOLDER.search(candidate):
                continue
            if b"tab-workspaces/" in candidate or b"/tmp/" in candidate:
                continue
            if len(candidate) in {40, 64, 128} and re.fullmatch(rb"[0-9a-fA-F]+", candidate):
                continue
            entropy = _shannon_entropy(candidate)
            if entropy < 4.3:
                continue
            line_number = payload.count(b"\n", 0, match.start()) + 1
            classification, has_credential, has_documentation = _entropy_candidate_classification(
                path, payload, match.start(), match.end()
            )
            classes: list[str] = []
            if re.search(rb"[A-Za-z]", candidate):
                classes.append("letters")
            if re.search(rb"[0-9]", candidate):
                classes.append("digits")
            if b"_" in candidate:
                classes.append("underscore")
            if re.search(rb"[+/=-]", candidate):
                classes.append("token-punctuation")
            candidates.append(SecretCandidate(
                path=path, line=line_number, length=len(candidate),
                entropy_bits=round(entropy, 2), character_classes=tuple(classes),
                credential_context=has_credential,
                documentation_context=has_documentation,
                classification=classification,
            ))
            if len(candidates) >= max_candidates:
                return tuple(candidates)
    return tuple(candidates)


def _read_changed_file(root: Path, relative: str, expected_sha256: str,
                       *, remaining_bytes: int) -> bytes:
    parts = PurePosixPath(relative).parts
    if (not parts or PurePosixPath(relative).is_absolute()
            or any(part in {"", ".", "..", ".git"} for part in parts)):
        raise StaticCheckError("changed file path is unsafe")
    path = root.joinpath(*parts)
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_mode & 0o077):
            raise StaticCheckError("changed file ownership, type or permissions are unsafe")
        if info.st_size > _MAX_SOURCE_FILE or info.st_size > remaining_bytes:
            raise StaticCheckError("changed source exceeds the static-check byte limit")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if before.st_ino != info.st_ino or before.st_dev != info.st_dev:
                raise StaticCheckError("changed file was replaced during inspection")
            payload = stream.read(_MAX_SOURCE_FILE + 1)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise StaticCheckError("changed source file could not be read safely") from exc
    if (len(payload) > _MAX_SOURCE_FILE or len(payload) != info.st_size
            or before.st_ino != after.st_ino or before.st_dev != after.st_dev
            or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
            or hashlib.sha256(payload).hexdigest() != expected_sha256):
        raise StaticCheckError("changed source differs from the verified workspace snapshot")
    return payload


def _run_python_syntax(root: Path, diff: WorkspaceDiff) -> CheckResult:
    sources = [(path, digest) for path, digest in diff.changed_file_sha256 if path.endswith(".py")]
    total = 0
    payloads: list[tuple[str, bytes]] = []
    try:
        for path, digest in sources:
            payload = _read_changed_file(root, path, digest, remaining_bytes=_MAX_SYNTAX_BYTES - total)
            total += len(payload)
            payloads.append((path, payload))
    except StaticCheckError:
        return CheckResult("python-syntax", "failed", "Python syntax validation failed or exceeded its bounded input")
    return check_python_syntax_payloads(payloads)


def _run_json_syntax(root: Path, diff: WorkspaceDiff) -> CheckResult:
    sources = [(path, digest) for path, digest in diff.changed_file_sha256 if path.endswith(".json")]
    total = 0
    payloads: list[tuple[str, bytes]] = []
    try:
        for path, digest in sources:
            payload = _read_changed_file(root, path, digest, remaining_bytes=_MAX_SYNTAX_BYTES - total)
            total += len(payload)
            payloads.append((path, payload))
    except StaticCheckError:
        return CheckResult("json-syntax", "failed", "JSON syntax validation failed or exceeded its bounded input")
    return check_json_syntax_payloads(payloads)



def _shannon_entropy(value: bytes) -> float:
    if not value:
        return 0.0
    counts: dict[int, int] = {}
    for byte in value:
        counts[byte] = counts.get(byte, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def scan_workspace_secrets(root: Path, diff: WorkspaceDiff) -> tuple[SecretFinding, ...]:
    """Scan changed workspace files using the same pure V1-M scanner as repository audit."""
    payloads: list[tuple[str, bytes]] = []
    total = 0
    for path, digest in diff.changed_file_sha256:
        payload = _read_changed_file(root, path, digest, remaining_bytes=_MAX_SYNTAX_BYTES - total)
        total += len(payload)
        payloads.append((path, payload))
    return scan_secret_payloads(payloads)


def _run_secret_scan(root: Path, diff: WorkspaceDiff) -> tuple[CheckResult, tuple[SecretFinding, ...]]:
    try:
        findings = scan_workspace_secrets(root, diff)
    except StaticCheckError:
        return CheckResult("secret-scan", "failed", "Secret scan could not safely read the bounded changed files"), ()
    if findings:
        return CheckResult(
            "secret-scan", "failed",
            f"{len(findings)} potential secret finding(s); values redacted, inspect paths and lines",
        ), findings
    return CheckResult(
        "secret-scan", "passed",
        "No configured secret patterns or high-entropy candidates found; heuristic scan is not exhaustive",
    ), ()

def run_static_checks(
    repository: str | Path,
    workspace: WorkspaceReceipt,
    *,
    plan: ExecutionPlan,
    policy: LocalPolicy,
    task: dict[str, Any],
    task_commit: str,
    persist_report: bool = False,
    max_workspace_files: int = 5000,
    max_workspace_bytes: int = 50 * 1024 * 1024,
) -> StaticCheckReceipt:
    """Run only the built-in trusted static-check registry; never execute task code."""
    if type(persist_report) is not bool:
        raise StaticCheckError("persist_report must be a boolean")
    if not isinstance(workspace, WorkspaceReceipt):
        raise StaticCheckError("a verified workspace receipt is required")
    if (type(max_workspace_files) is not int or not 1 <= max_workspace_files <= 10000
            or type(max_workspace_bytes) is not int or not 1 <= max_workspace_bytes <= 512 * 1024 * 1024):
        raise StaticCheckError("workspace limits are outside the local hard bounds")
    if (plan.policy_id != policy.policy_id
            or not isinstance(plan.task_sha256, str) or len(plan.task_sha256) != 64
            or workspace.task_id != plan.task_id):
        raise StaticCheckError("workspace, plan and current local policy do not match")
    mandatory = {"workspace-integrity", "path-scope", "secret-scan"}
    if not mandatory.issubset(set(policy.required_checks)):
        raise StaticCheckError("local policy must require workspace-integrity, path-scope and secret-scan")
    if not mandatory.issubset(set(plan.approved_checks)):
        raise StaticCheckError("approved plan is missing mandatory workspace checks")

    results: dict[str, CheckResult] = {}
    secret_findings: tuple[SecretFinding, ...] = ()
    diff: WorkspaceDiff | None = None
    try:
        diff = inspect_workspace_changes(
            workspace.path,
            workspace.manifest_path,
            expected_manifest_sha256=workspace.manifest_sha256,
            expected_task_id=workspace.task_id,
            expected_source_commit=workspace.source_commit,
            expected_base=workspace.expected_base,
            max_files=max_workspace_files,
            max_bytes=max_workspace_bytes,
        )
        results["workspace-integrity"] = CheckResult(
            "workspace-integrity", "passed",
            f"Workspace manifest verified; {len(diff.changed_paths)} changed path(s)",
        )
    except WorkspaceError:
        results["workspace-integrity"] = CheckResult(
            "workspace-integrity", "failed", "Workspace manifest or filesystem integrity check failed"
        )

    if diff is not None:
        try:
            validate_changed_paths(
                list(diff.changed_paths), plan=plan, policy=policy,
                task=task, task_sha256=plan.task_sha256, allow_empty=True,
            )
            if diff.changed_paths:
                summary = f"{len(diff.changed_paths)} changed path(s) satisfy local and task scope"
            else:
                summary = "No changed paths; empty workspace satisfies local and task scope"
            results["path-scope"] = CheckResult("path-scope", "passed", summary)
        except PlanningError:
            results["path-scope"] = CheckResult(
                "path-scope", "failed", "Changed paths exceed the approved local/task scope or plan"
            )
    else:
        results["path-scope"] = CheckResult(
            "path-scope", "skipped", "Skipped because workspace integrity did not pass"
        )

    scope_passed = results["path-scope"].status == "passed"
    root = Path(workspace.path)
    for check_id in plan.approved_checks:
        if check_id in results:
            continue
        if check_id == "secret-scan":
            if scope_passed and diff is not None:
                results[check_id], secret_findings = _run_secret_scan(root, diff)
            else:
                results[check_id] = CheckResult(check_id, "skipped", "Skipped because workspace integrity or scope failed")
        elif check_id == "python-syntax":
            results[check_id] = (
                _run_python_syntax(root, diff) if scope_passed and diff is not None
                else CheckResult(check_id, "skipped", "Skipped because workspace integrity or scope failed")
            )
        elif check_id == "json-syntax":
            results[check_id] = (
                _run_json_syntax(root, diff) if scope_passed and diff is not None
                else CheckResult(check_id, "skipped", "Skipped because workspace integrity or scope failed")
            )
        elif check_id not in _SUPPORTED_CHECKS:
            results[check_id] = CheckResult(
                check_id, "blocked", "No trusted built-in implementation exists for this check ID"
            )
        else:
            results[check_id] = CheckResult(
                check_id, "blocked", "Check ordering or registry configuration is invalid"
            )

    ordered = tuple(results[check_id] for check_id in plan.approved_checks)
    if any(item.status == "blocked" for item in ordered):
        overall = "blocked"
    elif any(item.status == "failed" for item in ordered):
        overall = "failed"
    else:
        overall = "passed"
    base_report = report_from_plan(
        plan, task_commit=task_commit, checks=ordered,
        base_commit=workspace.source_commit,
    )
    report = replace(base_report, phase="checks", status=overall, approved_checks=ordered)
    report_path: str | None = None
    if persist_report:
        try:
            report_path = str(write_report(repository, report))
        except ReportError as exc:
            raise StaticCheckError("static-check audit report could not be persisted") from exc
    return StaticCheckReceipt(
        diff=diff, report=report, report_path=report_path,
        secret_findings=secret_findings,
    )
