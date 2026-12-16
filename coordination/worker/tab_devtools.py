"""Fixed-profile, bounded test runner for exact TAB PR worktrees.

This is not an OS sandbox. It runs repository tests as the Termux UID with a
reduced environment and no GitHub/Kai credentials.
"""
from __future__ import annotations

from dataclasses import dataclass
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
from typing import Any

from .pr_worktree import PrWorktreeError, PrWorktreeManager


_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_READ_CHUNK = 64 * 1024
_MAX_TIMEOUT_SECONDS = 600

# Static kill switch: do not execute PR-controlled code on Termux until OS
# isolation and egress controls are evidenced and explicitly authorized.
# Open only in a separate reviewed change after those gates have passed.
TAB_DEVTOOLS_EXECUTION_GATE_PASSED = False


@dataclass(frozen=True)
class CheckSpec:
    check_id: str
    command: tuple[str, ...]


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    status: str
    exit_code: int | None
    duration_ms: int
    output_bytes: int
    output_truncated: bool
    log_path: str | None
    error: str | None = None


@dataclass(frozen=True)
class DevtoolsResult:
    schema: str
    status: str
    profile_id: str
    run_id: str
    commit_sha: str
    checks: tuple[CheckResult, ...]
    credentials_passed: str
    source_code_execution: str
    goose: str
    note: str


class DevtoolsError(RuntimeError):
    """Fixed-profile test runner refused to execute."""


def _check_specs() -> dict[str, CheckSpec]:
    python = sys.executable
    return {
        "repo-validate": CheckSpec(
            "repo-validate", (python, "scripts/validate_repo.py")
        ),
        "router-tests": CheckSpec(
            "router-tests", (
                python, "-m", "unittest", "discover",
                "-s", "tests/router", "-p", "test_*.py", "-v",
            )
        ),
        "tab-worker-tests": CheckSpec(
            "tab-worker-tests", (
                python, "-m", "unittest", "discover",
                "-s", "tests/coordination", "-p", "test_*.py", "-v",
            )
        ),
    }


def available_profiles() -> dict[str, tuple[str, ...]]:
    return {
        "repo-validation": ("repo-validate",),
        "router-regression": ("router-tests",),
        "tab-worker-regression": ("tab-worker-tests",),
        "ci-all": ("repo-validate", "router-tests", "tab-worker-tests"),
    }


def _ensure_private_dir(path: Path, *, uid: int) -> None:
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    except OSError:
        raise DevtoolsError("private devtools directory could not be created") from None
    try:
        info = path.lstat()
    except OSError:
        raise DevtoolsError("private devtools directory is unavailable") from None
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != uid or info.st_mode & 0o077):
        raise DevtoolsError("private devtools directory failed owner/type/mode checks")


def _terminate_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _private_test_environment(home: Path, tmp: Path) -> dict[str, str]:
    git = shutil.which("git")
    if not git:
        raise DevtoolsError("Git executable is unavailable")
    path_dirs = []
    for executable in (sys.executable, git):
        parent = str(Path(executable).resolve().parent)
        if parent not in path_dirs:
            path_dirs.append(parent)
    env = {
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "PATH": os.pathsep.join(path_dirs),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "file",
    }
    return env


def _write_private_log(path: Path, data: bytes, *, uid: int) -> None:
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise DevtoolsError("platform does not expose O_NOFOLLOW for private logs")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
    fd = os.open(path, flags, 0o600)
    info = os.fstat(fd)
    try:
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise DevtoolsError("private check log failed file validation")
        offset = 0
        while offset < len(data):
            written = os.write(fd, data[offset:])
            if written <= 0:
                raise DevtoolsError("private check log write did not complete")
            offset += written
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            current = path.lstat()
            if current.st_dev == info.st_dev and current.st_ino == info.st_ino:
                path.unlink()
        except OSError:
            pass
        raise
    else:
        os.close(fd)


def _run_bounded(
    command: tuple[str, ...],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: int,
    max_output_bytes: int,
) -> tuple[str, int | None, int, bytes, bool, str | None]:
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            list(command),
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            close_fds=True,
            start_new_session=True,
        )
    except OSError:
        return "blocked", None, 0, b"", False, "fixed check process could not be started"

    assert process.stdout is not None
    selector = selectors.DefaultSelector()
    os.set_blocking(process.stdout.fileno(), False)
    selector.register(process.stdout, selectors.EVENT_READ)
    output = bytearray()
    truncated = False
    error = None
    eof = False
    deadline = started + timeout_seconds
    try:
        while not eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                error = "fixed check timed out"
                break
            try:
                events = selector.select(min(remaining, 0.25))
            except OSError:
                error = "fixed check output selector failed"
                break
            for key, _ in events:
                try:
                    chunk = os.read(key.fileobj.fileno(), _READ_CHUNK)
                except BlockingIOError:
                    continue
                except OSError:
                    error = "fixed check output could not be read"
                    break
                if not chunk:
                    selector.unregister(key.fileobj)
                    eof = True
                    break
                available = max_output_bytes - len(output)
                if len(chunk) > available:
                    output.extend(chunk[:max(0, available)])
                    truncated = True
                    error = "fixed check output exceeded the local limit"
                    break
                output.extend(chunk)
            if error:
                break
    finally:
        selector.close()
        process.stdout.close()

    if error:
        _terminate_group(process)
        return "blocked", process.poll(), int((time.monotonic() - started) * 1000), bytes(output), truncated, error
    try:
        exit_code = process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        _terminate_group(process)
        return "blocked", None, int((time.monotonic() - started) * 1000), bytes(output), truncated, "fixed check process did not terminate"
    status = "passed" if exit_code == 0 else "failed"
    return status, exit_code, int((time.monotonic() - started) * 1000), bytes(output), truncated, None


def run_profile(
    *,
    worktree: str | Path,
    expected_head_sha: str,
    profile_id: str,
    owner: str = "example-org",
    repo: str = "termoose",
    timeout_seconds: int = 300,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    execution_authorized: bool = False,
) -> DevtoolsResult:
    """Run one allowlisted profile against a verified clean PR worktree."""
    if TAB_DEVTOOLS_EXECUTION_GATE_PASSED is not True:
        raise DevtoolsError(
            "TAB repository-code execution is hard-disabled until OS isolation and egress are verified and authorized"
        )
    if not execution_authorized:
        raise DevtoolsError("repository test execution requires explicit authorization")
    if profile_id not in available_profiles():
        raise DevtoolsError("unknown fixed test profile")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= _MAX_TIMEOUT_SECONDS:
        raise DevtoolsError("timeout_seconds must be in 1..600")
    if type(max_output_bytes) is not int or not 1024 <= max_output_bytes <= _MAX_OUTPUT_BYTES:
        raise DevtoolsError("max_output_bytes must be in 1024..2 MiB")
    if owner != "example-org" or repo != "termoose":
        raise DevtoolsError("repository is not in the local Termoose allowlist")
    if not isinstance(expected_head_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", expected_head_sha):
        raise DevtoolsError("expected PR commit SHA is invalid")

    home = Path(os.environ.get("HOME", "")).expanduser()
    if not home.is_absolute():
        raise DevtoolsError("HOME must be absolute")
    worktree_path = Path(worktree).expanduser()
    manager = PrWorktreeManager(home=home, owner=owner, repo=repo)
    try:
        manager._ensure_layout()
        if worktree_path.parent != manager.worktrees:
            raise DevtoolsError("worktree path is outside the fixed PR worktree directory")
        manager._verify_existing_worktree(worktree_path, expected_head_sha)
    except PrWorktreeError as exc:
        raise DevtoolsError(str(exc)) from None

    state_root = home / ".local" / "share" / "termoose" / "tab" / "devtools"
    logs_root = state_root / "logs"
    tmp_root = state_root / "tmp"
    uid = os.getuid()
    current = home
    for part in (".local", "share", "termoose", "tab", "devtools"):
        current = current / part
        _ensure_private_dir(current, uid=uid)
    _ensure_private_dir(logs_root, uid=uid)
    _ensure_private_dir(tmp_root, uid=uid)

    run_id = uuid.uuid4().hex
    results: list[CheckResult] = []
    aggregate = "passed"
    specs = _check_specs()
    try:
        with tempfile.TemporaryDirectory(prefix=f"run-{run_id}-", dir=tmp_root) as temp_dir:
            temp_home = Path(temp_dir) / "home"
            temp_tmp = Path(temp_dir) / "tmp"
            temp_home.mkdir(mode=0o700)
            temp_tmp.mkdir(mode=0o700)
            env = _private_test_environment(temp_home, temp_tmp)

            for check_id in available_profiles()[profile_id]:
                spec = specs[check_id]
                status, exit_code, duration_ms, output, truncated, error = _run_bounded(
                    spec.command,
                    cwd=worktree_path,
                    env=env,
                    timeout_seconds=timeout_seconds,
                    max_output_bytes=max_output_bytes,
                )
                log_path = logs_root / f"{run_id}-{check_id}.log"
                try:
                    _write_private_log(log_path, output, uid=uid)
                except (OSError, DevtoolsError):
                    status = "blocked"
                    error = "private check log could not be persisted"
                    log_path_value = None
                else:
                    log_path_value = str(log_path)
                results.append(CheckResult(
                    check_id=check_id,
                    status=status,
                    exit_code=exit_code,
                    duration_ms=duration_ms,
                    output_bytes=len(output),
                    output_truncated=truncated,
                    log_path=log_path_value,
                    error=error,
                ))
                # Always verify after running PR-controlled code, even when the
                # check failed or was blocked: a failing test may have dirtied
                # the worktree and must not leave it eligible for another pass.
                try:
                    manager._verify_existing_worktree(worktree_path, expected_head_sha)
                except PrWorktreeError:
                    aggregate = "blocked"
                    results.append(CheckResult(
                        check_id="worktree-integrity",
                        status="blocked",
                        exit_code=None,
                        duration_ms=0,
                        output_bytes=0,
                        output_truncated=False,
                        log_path=None,
                        error="PR worktree changed during check execution",
                    ))
                    break
                if status != "passed":
                    aggregate = "blocked" if status == "blocked" else "failed"
                    break
    except OSError as exc:
        raise DevtoolsError(f"private test environment could not be prepared (errno {exc.errno})") from None

    return DevtoolsResult(
        schema="TAB-devtools-v1",
        status=aggregate,
        profile_id=profile_id,
        run_id=run_id,
        commit_sha=expected_head_sha,
        checks=tuple(results),
        credentials_passed="none",
        source_code_execution="repository validation/tests executed",
        goose="not-invoked",
        note="same Android UID; reduced environment is not an OS sandbox; logs remain private on device",
    )
