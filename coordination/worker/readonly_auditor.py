"""Standalone, non-mutating repository auditor for TAB (R1 core).

This module never imports or executes repository code. Git is invoked only with
fixed read-only argv, a minimal environment, disabled hooks/config helpers,
bounded output and a timeout. Reports are emitted to stdout; persistence is opt-in.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from typing import Any

from .static_checks import (StaticCheckError, check_json_syntax_payloads,
                            check_python_syntax_payloads, scan_secret_payloads,
                            triage_high_entropy_payloads)
from .audit_report_store import (ReportStoreError, delete_report, list_reports,
                                 load_report, prune_reports, save_report)

SCHEMA = "TAB-repository-audit-v1"
MAX_FILES = 5000
MAX_DIRECTORIES = 10000
MAX_DEPTH = 64
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_GIT_OUTPUT = 1024 * 1024
MAX_SOURCE_BYTES = 10 * 1024 * 1024
MAX_FINDINGS = 100
SENSITIVE_NAMES = {".env", ".netrc", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "credentials.json"}
SENSITIVE_DIRS = {".ssh", ".aws", ".gnupg"}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx"}
SAFE_ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template"}
EXCLUDED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", ".tox"}

class AuditError(RuntimeError):
    """Audit stopped because a safety invariant could not be established."""


class GitCommandFailed(AuditError):
    """A fixed Git command returned a non-zero status."""


def _git_env(git: str) -> dict[str, str]:
    env = {"PATH": str(Path(git).parent) + os.pathsep + os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": "cat",
           "GIT_ATTR_NOSYSTEM": "1", "LC_ALL": "C", "LANG": "C"}
    # Git itself is resolved before this environment is installed.
    return env


def _run_git(git: str, root: Path, args: tuple[str, ...], timeout: float = 5.0) -> bytes:
    argv = [git, "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
            "-c", "core.untrackedCache=false", "-c", "diff.external=", "-c",
            "diff.renames=false", "-c", "pager.branch=false", "-C", str(root), *args]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=_git_env(git), close_fds=True,
                                shell=False, start_new_session=True)
    except OSError as exc:
        raise AuditError("git could not be started") from exc
    output = bytearray()
    selector = selectors.DefaultSelector()
    completed = False
    try:
        assert proc.stdout is not None
        selector.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AuditError("git command timed out")
            for key, _ in selector.select(min(0.1, remaining)):
                chunk = os.read(key.fileobj.fileno(), min(65536, MAX_GIT_OUTPUT + 1 - len(output)))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                output.extend(chunk)
                if len(output) > MAX_GIT_OUTPUT:
                    raise AuditError("git output exceeded the hard limit")
        remaining = deadline - time.monotonic()
        if remaining <= 0 or proc.wait(timeout=remaining) != 0:
            raise GitCommandFailed("git command failed")
        completed = True
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError("git command failed or timed out") from exc
    finally:
        selector.close()
        if not completed:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        if proc.stdout is not None:
            proc.stdout.close()
    return bytes(output)


def _read_file_at(directory_fd: int, name: str, before: os.stat_result) -> bytes:
    """Open a leaf relative to an already-open directory; never follow the leaf symlink."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(name, flags, dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_ino != before.st_ino
                    or opened.st_dev != before.st_dev or opened.st_uid != os.getuid()
                    or opened.st_nlink != 1 or opened.st_size != before.st_size
                    or opened.st_mtime_ns != before.st_mtime_ns
                    or opened.st_ctime_ns != before.st_ctime_ns):
                raise AuditError("file changed or has unsafe ownership/type")
            data = stream.read(MAX_FILE_BYTES + 1)
            after = os.fstat(stream.fileno())
        if (len(data) != before.st_size or len(data) > MAX_FILE_BYTES
                or after.st_ino != opened.st_ino or after.st_dev != opened.st_dev
                or after.st_size != opened.st_size or after.st_mtime_ns != opened.st_mtime_ns
                or after.st_ctime_ns != opened.st_ctime_ns):
            raise AuditError("file changed during bounded read")
        return data
    except OSError as exc:
        raise AuditError("file could not be read safely") from exc


def _is_sensitive_path(path: str) -> bool:
    parts = tuple(part.casefold() for part in Path(path).parts)
    name = parts[-1] if parts else ""
    return (
        any(part in SENSITIVE_DIRS for part in parts)
        or name in SENSITIVE_NAMES
        or (name.startswith(".env") and name not in SAFE_ENV_TEMPLATES)
        or Path(name).suffix.casefold() in SENSITIVE_SUFFIXES
    )


def _inventory(root: Path) -> tuple[list[tuple[str, bytes]], dict[str, int], list[dict[str, str]]]:
    """Walk with directory descriptors so a replaced parent symlink cannot escape root."""
    files: list[tuple[str, bytes]] = []
    counts = {"files": 0, "bytes": 0, "skipped": 0, "directories": 0}
    findings: list[dict[str, str]] = []
    root_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        root_fd = os.open(root, root_flags)
        root_info = os.fstat(root_fd)
        if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid():
            os.close(root_fd)
            raise AuditError("repository root changed or has unsafe ownership")
    except OSError as exc:
        raise AuditError("repository root could not be opened safely") from exc
    stack: list[tuple[int, str, int]] = [(root_fd, "", 0)]
    try:
        while stack:
            directory_fd, prefix, depth = stack.pop()
            try:
                directory_info = os.fstat(directory_fd)
                with os.scandir(directory_fd) as scan:
                    entries = sorted(scan, key=lambda entry: entry.name)
                for entry in entries:
                    relative = f"{prefix}/{entry.name}" if prefix else entry.name
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise AuditError("filesystem entry changed during inventory") from exc
                    if stat.S_ISLNK(info.st_mode):
                        findings.append({"check_id": "filesystem", "status": "failed",
                                         "rule_id": "symlink", "path": relative})
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if entry.name.casefold() in SENSITIVE_DIRS:
                            findings.append({"check_id": "policy-paths", "status": "failed",
                                             "rule_id": "credential-shaped-directory", "path": relative})
                            continue
                        if entry.name in EXCLUDED_DIRS:
                            continue
                        if depth >= MAX_DEPTH or counts["directories"] >= MAX_DIRECTORIES:
                            raise AuditError("directory traversal exceeded its depth/count bound")
                        if info.st_uid != os.getuid():
                            raise AuditError("directory ownership is not the current user")
                        child_fd = os.open(entry.name, root_flags, dir_fd=directory_fd)
                        child_info = os.fstat(child_fd)
                        if (not stat.S_ISDIR(child_info.st_mode) or child_info.st_ino != info.st_ino
                                or child_info.st_dev != info.st_dev or child_info.st_uid != os.getuid()):
                            os.close(child_fd)
                            raise AuditError("directory changed during no-follow traversal")
                        counts["directories"] += 1
                        stack.append((child_fd, relative, depth + 1))
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        findings.append({"check_id": "filesystem", "status": "failed",
                                         "rule_id": "special-file", "path": relative})
                        continue
                    if info.st_uid != os.getuid() or info.st_nlink != 1:
                        findings.append({"check_id": "filesystem", "status": "failed",
                                         "rule_id": "ownership-or-hardlink", "path": relative})
                        continue
                    if _is_sensitive_path(relative):
                        counts["skipped"] += 1
                        findings.append({"check_id": "policy-paths", "status": "failed",
                                         "rule_id": "credential-shaped-path", "path": relative})
                        findings.append({"check_id": "inventory", "status": "skipped",
                                         "rule_id": "sensitive-file-not-read", "path": relative})
                        continue
                    if info.st_size > MAX_FILE_BYTES:
                        counts["skipped"] += 1
                        findings.append({"check_id": "inventory", "status": "skipped",
                                         "rule_id": "file-over-1MiB", "path": relative})
                        continue
                    if counts["files"] >= MAX_FILES or counts["bytes"] + info.st_size > MAX_TOTAL_BYTES:
                        raise AuditError("repository inventory exceeded hard file/byte limits")
                    data = _read_file_at(directory_fd, entry.name, info)
                    files.append((relative, data))
                    counts["files"] += 1
                    counts["bytes"] += len(data)
                directory_after = os.fstat(directory_fd)
                if (directory_after.st_ino != directory_info.st_ino
                        or directory_after.st_dev != directory_info.st_dev
                        or directory_after.st_mtime_ns != directory_info.st_mtime_ns
                        or directory_after.st_ctime_ns != directory_info.st_ctime_ns):
                    raise AuditError("directory entries changed during inventory")
            finally:
                os.close(directory_fd)
    finally:
        for directory_fd, _, _ in stack:
            try:
                os.close(directory_fd)
            except OSError:
                pass
    files.sort(key=lambda item: item[0])
    return files, counts, findings


def _bounded_gzip_payload(
    payload: bytes, *, max_output_bytes: int = MAX_FILE_BYTES,
) -> bytes | None:
    """Return bounded UTF-8 gzip text, or None when it is invalid/unsafe to scan."""
    if (not isinstance(payload, bytes) or type(max_output_bytes) is not int
            or not 1 <= max_output_bytes <= MAX_FILE_BYTES
            or not payload.startswith(b"\x1f\x8b")):
        return None
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(payload), mode="rb") as stream:
            decompressed = stream.read(max_output_bytes + 1)
    except (OSError, EOFError, zlib.error):
        return None
    if len(decompressed) > max_output_bytes or b"\x00" in decompressed:
        return None
    try:
        decompressed.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    return decompressed


def _secret_scan_inputs(
    files: list[tuple[str, bytes]],
) -> tuple[list[tuple[str, bytes]], list[str], list[str]]:
    """Prepare text and bounded gzip payloads without executing or persisting them."""
    text_files: list[tuple[str, bytes]] = []
    gzip_files: list[tuple[str, bytes]] = []
    binary_paths: list[str] = []
    for path, payload in files:
        if path.casefold().endswith(".gz"):
            gzip_files.append((path, payload))
        elif b"\x00" in payload:
            binary_paths.append(path)
        else:
            text_files.append((path, payload))

    scan_files = list(text_files)
    compressed_paths: list[str] = []
    # Match the scanner's aggregate 10 MiB input cap before decompressing archives.
    remaining_gzip_bytes = max(0, MAX_SOURCE_BYTES - sum(len(payload) for _, payload in text_files))
    for path, payload in gzip_files:
        if remaining_gzip_bytes <= 0:
            binary_paths.append(path)
            continue
        limit = min(MAX_FILE_BYTES, remaining_gzip_bytes)
        decompressed = _bounded_gzip_payload(payload, max_output_bytes=limit)
        if decompressed is None:
            binary_paths.append(path)
        else:
            scan_files.append((path, decompressed))
            compressed_paths.append(path)
            remaining_gzip_bytes -= len(decompressed)
    return scan_files, binary_paths, compressed_paths


def _check_sources(files: list[tuple[str, bytes]]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Reuse the trusted V1-J parsers on the bytes already read without following paths."""
    results = [check_python_syntax_payloads(files), check_json_syntax_payloads(files)]
    checks = [{"check_id": item.check_id, "status": item.status, "detail": item.summary}
              for item in results]
    findings = [{"check_id": item.check_id, "status": "failed",
                 "rule_id": "invalid-source", "detail": item.summary}
                for item in results if item.status == "failed"]
    return checks, findings


def _check_path_policy(files: list[tuple[str, bytes]]) -> list[dict[str, str]]:
    """Check only the names of files whose contents were safe to read."""
    findings: list[dict[str, str]] = []
    for path, _payload in files:
        if _is_sensitive_path(path):
            findings.append({"check_id": "policy-paths", "status": "failed",
                             "rule_id": "credential-shaped-path", "path": path})
    return findings


def audit_repository(
    repository: str | os.PathLike[str], *, include_secret_triage: bool = False,
) -> dict[str, Any]:
    if type(include_secret_triage) is not bool:
        raise AuditError("secret triage mode must be a boolean")
    supplied = Path(repository).expanduser()
    if not supplied.is_absolute():
        raise AuditError("repository path must be absolute")
    try:
        for component in (Path(supplied.anchor), *supplied.parents[::-1], supplied):
            if component != Path(supplied.anchor) and stat.S_ISLNK(component.lstat().st_mode):
                raise AuditError("repository path contains a symbolic link")
        root = supplied.resolve(strict=True)
        info = root.stat()
    except OSError as exc:
        raise AuditError("repository path is unavailable") from exc
    if not root.is_dir() or info.st_uid != os.getuid() or supplied.is_symlink():
        raise AuditError("repository root must be a user-owned real directory")
    git = shutil.which("git")
    if git is None:
        raise AuditError("git is unavailable")
    git = str(Path(git).resolve(strict=True))
    top = _run_git(git, root, ("rev-parse", "--show-toplevel")).decode("utf-8", "strict").strip()
    if Path(top).resolve(strict=True) != root:
        raise AuditError("supplied path is not the Git checkout root")
    head = _run_git(git, root, ("rev-parse", "--verify", "HEAD")).decode("ascii", "strict").strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", head):
        raise AuditError("Git HEAD identifier is malformed")
    status = _run_git(git, root, ("status", "--porcelain=v1", "-z", "--untracked-files=all"))
    try:
        _run_git(git, root, ("diff", "--no-ext-diff", "--no-textconv", "--check"))
        diff_check_failed = False
    except GitCommandFailed:
        diff_check_failed = True
    diff_stat = _run_git(git, root, ("diff", "--no-ext-diff", "--no-textconv", "--stat"))
    log = _run_git(git, root, ("log", "--no-notes", "--no-decorate", "-5", "--format=%H"))
    files, inventory, findings = _inventory(root)
    source_results, source_findings = _check_sources(files)
    findings.extend(source_findings)
    path_findings = [item for item in findings if item.get("check_id") == "policy-paths"]
    file_path_findings = _check_path_policy(files)
    path_findings.extend(file_path_findings)
    findings.extend(file_path_findings)
    secret_scan_files, binary_paths, compressed_paths = _secret_scan_inputs(files)
    for path in binary_paths[:MAX_FINDINGS]:
        findings.append({"check_id": "secret-scan", "status": "skipped",
                         "rule_id": "binary-file-not-secret-scanned", "path": path})
    inventory_skipped = inventory["skipped"] or any(
        item.get("check_id") == "inventory" and item.get("status") == "skipped"
        for item in findings
    )
    secret_scan_skipped = bool(binary_paths)
    checks = [
        {"check_id": "git-readonly", "status": "passed",
         "detail": "fixed read-only Git queries completed; working tree status captured"},
        {"check_id": "filesystem", "status": "failed" if any(x["check_id"] == "filesystem" for x in findings) else "passed",
         "detail": "bounded no-follow inventory; .git and known generated/cache directories excluded"},
        {"check_id": "inventory", "status": "blocked" if inventory_skipped else "passed",
         "detail": "all non-excluded regular files inventoried within configured bounds" if not inventory_skipped else "one or more files were skipped during inventory"},
        {"check_id": "git-diff-check", "status": "failed" if diff_check_failed else "passed",
         "detail": "git diff --check"},
        *source_results,
        {"check_id": "policy-paths", "status": "failed" if path_findings else "passed",
         "detail": "credential-shaped filenames and directories checked"},
        {"check_id": "secret-scan", "status": "blocked" if secret_scan_skipped else "passed",
         "detail": "one or more binary files were not scanned" if secret_scan_skipped else "reused V1-M patterns; bounded UTF-8 gzip payloads scanned in memory; not exhaustive"},
    ]
    findings_truncated = len(binary_paths) > MAX_FINDINGS
    try:
        secret_findings = scan_secret_payloads(secret_scan_files)
    except StaticCheckError:
        secret_findings = ()
        next(item for item in checks if item["check_id"] == "secret-scan")["status"] = "blocked"
        findings.append({"check_id": "secret-scan", "status": "blocked",
                         "rule_id": "scan-input-bound", "detail": "secret scan exceeded trusted input bounds"})
    for item in secret_findings:
        findings.append({"check_id": "secret-scan", "status": "failed",
                         "rule_id": item.rule_id, "path": item.path, "line": item.line})
    if len(secret_findings) >= MAX_FINDINGS:
        findings_truncated = True
    if any(item["check_id"] == "secret-scan" and item.get("status") == "failed" for item in findings):
        next(item for item in checks if item["check_id"] == "secret-scan")["status"] = "failed"
    if secret_scan_skipped:
        next(item for item in checks if item["check_id"] == "secret-scan")["status"] = "blocked"
    secret_triage: dict[str, Any] | None = None
    if include_secret_triage:
        candidates = triage_high_entropy_payloads(secret_scan_files)
        secret_triage = {
            "candidate_count": len(candidates),
            "candidate_limit": 500,
            "limit_reached": len(candidates) >= 500,
            "values_included": False,
            "candidates": [{
                "path": item.path, "line": item.line, "length": item.length,
                "entropy_bits": item.entropy_bits,
                "character_classes": list(item.character_classes),
                "credential_context": item.credential_context,
                "documentation_context": item.documentation_context,
                "classification": item.classification,
            } for item in candidates],
        }
    if any(item.get("check_id") == "inventory" and item.get("status") == "skipped" for item in findings):
        next(item for item in checks if item["check_id"] == "inventory")["status"] = "blocked"
    if findings_truncated or any(item["status"] in {"blocked", "skipped"} for item in checks) or any(item.get("status") == "skipped" for item in findings):
        overall = "blocked"
    elif findings or any(item["status"] == "failed" for item in checks):
        overall = "findings"
    else:
        overall = "passed"
    return {
        "schema": SCHEMA, "report_id": uuid.uuid4().hex,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repository": {"root": str(root), "head": head, "working_tree": "dirty" if status else "clean"},
        "git": {"status_porcelain_v1_z": status.decode("utf-8", "replace"),
                "diff_stat": diff_stat.decode("utf-8", "replace"),
                "recent_commits": log.decode("utf-8", "replace")},
        "inventory": inventory, "limits": {"max_files": MAX_FILES, "max_directories": MAX_DIRECTORIES, "max_depth": MAX_DEPTH,
        "max_total_bytes": MAX_TOTAL_BYTES, "max_file_bytes": MAX_FILE_BYTES,
        "max_git_output_bytes": MAX_GIT_OUTPUT, "max_parser_bytes": MAX_SOURCE_BYTES,
        "max_findings": MAX_FINDINGS},
        "findings_truncated": findings_truncated,
        "secret_scan": {"scanned_files": len(secret_scan_files),
                        "skipped_binary_files": len(binary_paths),
                        "compressed_files_scanned": len(compressed_paths)},
        **({"secret_triage": secret_triage} if secret_triage is not None else {}),
        "checks": checks, "findings": findings, "status": overall,
        "execution": "not-performed", "goose": "not-invoked",
        "network": "not-used", "repository_mutations": "none",
    }


def _run_local_git(git: str, root: Path, args: tuple[str, ...], timeout: float = 5.0) -> bytes:
    try:
        result = subprocess.run(
            [git, *args], cwd=root, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, env=_git_env(git), check=False, shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError("synthetic self-test Git command failed or timed out") from exc
    if result.returncode != 0 or len(result.stdout) > 4096:
        raise AuditError("synthetic self-test Git command failed")
    return result.stdout


def doctor_report(profile: str = "full") -> dict[str, Any]:
    """Read-only capability report for the selected auditor feature profile."""
    if profile not in {"audit-only", "full"}:
        raise ValueError("unsupported doctor profile")
    git = shutil.which("git")
    checks: list[dict[str, str]] = []
    checks.append({"check_id": "python-version",
                   "status": "passed" if sys.version_info >= (3, 10) else "blocked",
                   "detail": f"Python {sys.version_info.major}.{sys.version_info.minor}"})
    if git is None:
        checks.append({"check_id": "git", "status": "blocked", "detail": "Git executable not found"})
    else:
        try:
            version = subprocess.run([str(Path(git).resolve(strict=True)), "--version"],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, timeout=3,
                                     env=_git_env(str(Path(git).resolve(strict=True))),
                                     check=False, shell=False)
            valid = version.returncode == 0 and len(version.stdout) <= 128
            checks.append({"check_id": "git", "status": "passed" if valid else "blocked",
                           "detail": version.stdout.decode("ascii", "replace").strip() if valid else "Git version probe failed"})
        except (OSError, subprocess.TimeoutExpired):
            checks.append({"check_id": "git", "status": "blocked", "detail": "Git version probe failed"})
    capabilities = {
        "nofollow": hasattr(os, "O_NOFOLLOW"),
        "directory_open": hasattr(os, "O_DIRECTORY"),
        "dir_fd_open": os.open in getattr(os, "supports_dir_fd", set()),
        "dir_fd_mkdir": os.mkdir in getattr(os, "supports_dir_fd", set()),
        "dir_fd_link": callable(getattr(os, "link", None)) and getattr(os, "link") in getattr(os, "supports_dir_fd", set()),
        "dir_fd_unlink": os.unlink in getattr(os, "supports_dir_fd", set()),
        "dir_fd_stat": os.stat in getattr(os, "supports_dir_fd", set()),
        "scandir_fd": os.scandir in getattr(os, "supports_fd", set()),
        "stat_nofollow": os.stat in getattr(os, "supports_follow_symlinks", set()),
        "fsync": callable(getattr(os, "fsync", None)),
        "nanosecond_file_times": hasattr(os.stat_result, "st_mtime_ns") and hasattr(os.stat_result, "st_ctime_ns"),
        "process_groups": hasattr(os, "killpg") and hasattr(signal, "SIGKILL"),
    }
    # Audit inventory needs descriptor-relative open/scandir and no-follow metadata.
    # Hard-link, mkdir, unlink, dir_fd stat and fsync belong to optional report storage.
    audit_only = {"nofollow", "directory_open", "dir_fd_open", "scandir_fd",
                  "stat_nofollow", "nanosecond_file_times", "process_groups"}
    selected = capabilities if profile == "full" else {
        key: value for key, value in capabilities.items() if key in audit_only
    }
    for key, available in selected.items():
        checks.append({"check_id": f"fs-{key}", "status": "passed" if available else "blocked",
                       "detail": "available" if available else "unavailable"})
    overall = "passed" if all(item["status"] == "passed" for item in checks) else "blocked"
    return {"schema": "TAB-auditor-doctor-v1", "profile": profile,
            "status": overall, "checks": checks,
            "execution": "not-performed", "goose": "not-invoked",
            "network": "not-used", "repository_mutations": "none"}


def self_test_report(profile: str = "full") -> dict[str, Any]:
    """Exercise the selected auditor profile against synthetic temporary data only."""
    if profile not in {"audit-only", "full"}:
        raise ValueError("unsupported self-test profile")
    git = shutil.which("git")
    if git is None:
        raise AuditError("Git is required for the synthetic self-test")
    git = str(Path(git).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="tab-auditor-self-test-") as temporary:
        root = Path(temporary) / "fixture"
        root.mkdir()
        _run_local_git(git, root, ("init", "-q"))
        _run_local_git(git, root, ("config", "user.name", "TAB synthetic self-test"))
        _run_local_git(git, root, ("config", "user.email", "tab-self-test@example.invalid"))
        source = root / "fixture.py"
        source.write_text("answer = 42\n", encoding="utf-8")
        (root / "fixture.json").write_text('{"answer": 42}\n', encoding="utf-8")
        _run_local_git(git, root, ("add", "fixture.py", "fixture.json"))
        _run_local_git(git, root, ("commit", "-q", "-m", "synthetic auditor fixture"))
        before_source = hashlib.sha256(source.read_bytes()).hexdigest()
        before_index = hashlib.sha256((root / ".git" / "index").read_bytes()).hexdigest()
        first = audit_repository(root)
        second = audit_repository(root)
        if first["status"] != "passed" or second["status"] != "passed":
            raise AuditError("synthetic repository did not pass the read-only audit")
        if first["repository"]["head"] != second["repository"]["head"]:
            raise AuditError("synthetic audit changed the Git HEAD")
        if hashlib.sha256(source.read_bytes()).hexdigest() != before_source:
            raise AuditError("synthetic audit changed a source fixture")
        if hashlib.sha256((root / ".git" / "index").read_bytes()).hexdigest() != before_index:
            raise AuditError("synthetic audit changed the Git index")
        checks = ["synthetic-git-init", "python-json-syntax", "secret-scan",
                  "read-only-repeat", "head-index-source-unchanged"]
        if profile == "full":
            from unittest.mock import patch
            from .audit_report_store import (delete_report, list_reports, load_report,
                                             save_report, store_directory_path)
            private_home = Path(temporary) / "private-home"
            private_home.mkdir(mode=0o700)
            private_home.chmod(0o700)
            report_id = uuid.uuid4().hex
            synthetic_report = {
                "schema": SCHEMA, "report_id": report_id,
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "repository": {"root": str(root), "head": first["repository"]["head"],
                               "working_tree": "clean"},
                "status": "passed", "findings": [],
                "execution": "not-performed", "goose": "not-invoked",
                "network": "not-used", "repository_mutations": "none",
            }
            with patch("coordination.worker.audit_report_store.Path.home",
                       return_value=private_home):
                stored_path = save_report(synthetic_report, repository=root)
                if (stored_path.stat().st_mode & 0o777) != 0o600:
                    raise AuditError("synthetic private report permissions are incorrect")
                if (store_directory_path().stat().st_mode & 0o777) != 0o700:
                    raise AuditError("synthetic private report directory permissions are incorrect")
                if load_report(report_id) != synthetic_report:
                    raise AuditError("synthetic private report round-trip failed")
                listed = list_reports()
                if len(listed) != 1 or listed[0]["report_id"] != report_id:
                    raise AuditError("synthetic private report listing failed")
                delete_report(report_id)
                if list_reports():
                    raise AuditError("synthetic private report explicit deletion failed")
            checks.extend(["private-report-store-roundtrip", "private-report-store-permissions",
                           "private-report-store-explicit-delete"])
    return {"schema": "TAB-auditor-self-test-v1", "profile": profile, "status": "passed",
            "checks": checks,
            "fixture": "temporary synthetic repository" + (
                " and private report store" if profile == "full" else ""
            ) + "; removed on completion",
            "execution": "not-performed", "goose": "not-invoked",
            "network": "not-used", "repository_mutations": "none"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TAB one-shot read-only repository auditor")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--repo", help="absolute path to a user-owned Git checkout root")
    mode.add_argument("--triage-secrets", metavar="PATH",
                      help="emit redacted metadata for high-entropy candidates in a checkout")
    mode.add_argument("--doctor", action="store_true", help="inspect local runtime capabilities without writing")
    mode.add_argument("--self-test", action="store_true", help="run a synthetic test in a temporary directory")
    mode.add_argument("--list-reports", action="store_true", help="list privately stored audit report metadata")
    mode.add_argument("--show-report", metavar="REPORT_ID", help="print one privately stored audit report")
    mode.add_argument("--delete-report", metavar="REPORT_ID", help="delete one report explicitly")
    mode.add_argument("--prune-reports", action="store_true", help="explicitly delete reports older than the retention period")
    parser.add_argument("--persist-report", action="store_true",
                        help="explicitly persist the redacted report outside the audited checkout")
    parser.add_argument("--profile", choices=("audit-only", "full"), default="full",
                        help="capability/self-test profile; full includes private report-store checks")
    parser.add_argument("--retention-days", type=int, default=90,
                        help="age threshold for explicit --prune-reports (1–3650 days; default 90)")
    args = parser.parse_args(argv)
    audit_mode = bool(args.repo or args.triage_secrets)
    if args.profile != "full" and not (args.doctor or args.self_test):
        parser.error("--profile is valid only with --doctor or --self-test")
    if args.persist_report and not audit_mode:
        parser.error("--persist-report requires --repo or --triage-secrets")
    if not args.prune_reports and args.retention_days != 90:
        parser.error("--retention-days is valid only with --prune-reports")
    try:
        if args.doctor:
            report = doctor_report(profile=args.profile)
        elif args.self_test:
            report = self_test_report(profile=args.profile)
        elif args.list_reports:
            report = {"schema": "TAB-audit-report-list-v1", "reports": list_reports()}
        elif args.show_report:
            report = load_report(args.show_report)
        elif args.delete_report:
            delete_report(args.delete_report)
            report = {"schema": "TAB-audit-report-delete-v1", "deleted": args.delete_report}
        elif args.prune_reports:
            removed = prune_reports(retention_days=args.retention_days)
            report = {"schema": "TAB-audit-report-prune-v1", "retention_days": args.retention_days,
                      "deleted_count": len(removed), "deleted_report_ids": removed}
        elif args.triage_secrets:
            report = audit_repository(args.triage_secrets, include_secret_triage=True)
        else:
            report = audit_repository(args.repo)
    except (AuditError, ReportStoreError, UnicodeError, OSError) as exc:
        print(json.dumps({"schema": SCHEMA, "status": "blocked",
                          "error": str(exc), "execution": "not-performed",
                          "goose": "not-invoked", "network": "not-used",
                          "repository_mutations": "none"}, sort_keys=True))
        return 2
    persistence_failed = False
    if args.persist_report:
        try:
            stored_path = save_report(report, repository=args.repo or args.triage_secrets)
            report["report_storage"] = {"status": "stored", "path": str(stored_path)}
        except ReportStoreError as exc:
            report["report_storage"] = {"status": "blocked", "error": str(exc)}
            persistence_failed = True
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    if persistence_failed:
        return 2
    if args.doctor or args.self_test:
        return 0 if report.get("status") == "passed" else 2
    if not audit_mode:
        return 0
    if report.get("status") == "passed":
        return 0
    if report.get("status") == "findings":
        return 1
    if report.get("status") == "blocked":
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
