"""Safe, non-executing source snapshots for TAB task workspaces.

The builder copies Git blob objects directly into a private directory outside the
checkout. It does not use checkout, archive attributes, smudge filters, hooks,
submodules, or task-controlled commands. This is filesystem hygiene, not a sandbox.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from typing import BinaryIO

_SHA = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_TASK_ID = re.compile(r"^TAB-[0-9]{8}-[0-9]{3}$")
_CHUNK = 64 * 1024


class WorkspaceError(RuntimeError):
    """Workspace could not be created without violating local invariants."""


@dataclass(frozen=True, slots=True)
class WorkspaceDiff:
    added: tuple[str, ...]
    modified: tuple[str, ...]
    deleted: tuple[str, ...]
    changed_file_sha256: tuple[tuple[str, str], ...] = ()

    @property
    def changed_paths(self) -> tuple[str, ...]:
        return tuple(sorted((*self.added, *self.modified, *self.deleted)))


@dataclass(frozen=True, slots=True)
class WorkspaceReceipt:
    task_id: str
    source_commit: str
    expected_base: str
    path: str
    file_count: int
    total_bytes: int
    manifest_path: str
    manifest_sha256: str
    git_metadata: str = "absent"
    execution: str = "not-performed"
    goose: str = "not-invoked"


def _environment() -> dict[str, str]:
    env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG", "LC_ALL") if os.environ.get(key)}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
    })
    return env


def _git(repo: Path, *args: str, timeout: int) -> str:
    try:
        result = subprocess.run(
            ["git", "-c", "core.hooksPath=" + os.devnull,
             "-c", "protocol.ext.allow=never", "-C", str(repo), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="ascii", errors="strict", timeout=timeout,
            env=_environment(), check=False,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        raise WorkspaceError("local Git metadata check failed or timed out") from exc
    if result.returncode:
        raise WorkspaceError("local Git metadata check failed")
    return result.stdout.strip()


def _git_bytes(repo: Path, *args: str, timeout: int) -> bytes:
    try:
        result = subprocess.run(
            ["git", "-c", "core.hooksPath=" + os.devnull,
             "-c", "protocol.ext.allow=never", "-C", str(repo), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, env=_environment(), check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkspaceError("local Git tree listing failed or timed out") from exc
    if result.returncode:
        raise WorkspaceError("local Git tree listing failed")
    return result.stdout


def _git_bytes_bounded(
    repo: Path, *args: str, timeout: int, max_output_bytes: int
) -> bytes:
    """Capture a bounded Git stdout stream and terminate its process group on failure."""
    if type(timeout) is not int or timeout < 1:
        raise WorkspaceError("Git tree listing timeout must be a positive integer")
    if type(max_output_bytes) is not int or max_output_bytes < 1:
        raise WorkspaceError("Git tree listing output limit must be a positive integer")
    try:
        process = subprocess.Popen(
            ["git", "-c", "core.hooksPath=" + os.devnull,
             "-c", "protocol.ext.allow=never", "-C", str(repo), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=_environment(), close_fds=True, shell=False, start_new_session=True,
        )
    except OSError as exc:
        raise WorkspaceError("bounded Git tree listing could not be started") from exc

    output = bytearray()
    selector = selectors.DefaultSelector()
    completed = False
    try:
        assert process.stdout is not None
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WorkspaceError("Git tree listing timed out")
            for key, _ in selector.select(min(0.2, remaining)):
                chunk = os.read(
                    key.fileobj.fileno(),
                    min(65536, max_output_bytes + 1 - len(output)),
                )
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                output.extend(chunk)
                if len(output) > max_output_bytes:
                    raise WorkspaceError("Git tree listing exceeds the configured metadata bound")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WorkspaceError("Git tree listing timed out")
        try:
            return_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            raise WorkspaceError("Git tree listing timed out") from exc
        completed = True
    except OSError as exc:
        raise WorkspaceError("bounded Git tree listing failed while reading output") from exc
    finally:
        selector.close()
        if not completed:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    process.kill()
                except OSError:
                    pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    try:
                        process.kill()
                    except OSError:
                        pass
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired as exc:
                    raise WorkspaceError("Git tree listing process could not be reaped") from exc
        if process.stdout is not None:
            process.stdout.close()

    if return_code != 0:
        raise WorkspaceError("bounded Git tree listing failed")
    return bytes(output)


def _private_directory(path: Path, *, create: bool) -> None:
    try:
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
    except OSError as exc:
        raise WorkspaceError("private workspace directory is unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or not hasattr(os, "getuid") or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        raise WorkspaceError("workspace directories must be real, user-owned and mode 0700")


def _safe_member_path(name: str) -> tuple[str, ...]:
    if not isinstance(name, str) or not name or len(name) > 4096:
        raise WorkspaceError("Git tree contains an invalid path")
    try:
        name.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise WorkspaceError("Git tree path is not valid UTF-8") from exc
    if (name.startswith("/") or chr(92) in name or chr(0) in name
            or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise WorkspaceError("Git tree contains an unsafe path")
    parts = tuple(name.split("/"))
    if any(part in {"", ".", "..", ".git"} for part in parts):
        raise WorkspaceError("Git tree contains traversal or Git metadata path")
    parsed = PurePosixPath(name)
    if parsed.is_absolute() or tuple(parsed.parts) != parts:
        raise WorkspaceError("Git tree path is not canonical")
    return parts


def _ensure_directory(root: Path, parts: tuple[str, ...]) -> Path:
    current = root
    for part in parts:
        current = current / part
        try:
            current.mkdir(mode=0o700, exist_ok=True)
            info = current.lstat()
        except OSError as exc:
            raise WorkspaceError("could not create workspace directory") from exc
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise WorkspaceError("Git tree path collides with a non-directory")
    return current


def _write_blob(root: Path, path: str, source: BinaryIO, size: int,
                *, executable: bool) -> str:
    parts = _safe_member_path(path)
    parent = _ensure_directory(root, parts[:-1])
    destination = parent / parts[-1]
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(destination, flags, 0o700 if executable else 0o600)
    except OSError as exc:
        raise WorkspaceError("Git tree contains duplicate or unsafe file paths") from exc
    remaining = size
    digest = hashlib.sha256()
    try:
        with os.fdopen(descriptor, "wb") as stream:
            while remaining:
                chunk = source.read(min(_CHUNK, remaining))
                if not chunk:
                    raise WorkspaceError("Git blob ended before its declared size")
                stream.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        raise WorkspaceError("could not safely write Git blob") from exc
    return digest.hexdigest()


def create_workspace(
    repository: str | Path,
    *,
    task_id: str,
    source_commit: str,
    expected_base: str,
    max_files: int = 5000,
    max_bytes: int = 50 * 1024 * 1024,
    timeout: int = 60,
) -> WorkspaceReceipt:
    """Create a bounded, symlink-free snapshot descended from expected_base.

    Git tree/blob objects are read directly, avoiding checkout filters and
    export-ignore/export-subst attributes. The output has no .git directory.
    """
    if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
        raise WorkspaceError("invalid task ID")
    if not isinstance(source_commit, str) or not _SHA.fullmatch(source_commit):
        raise WorkspaceError("source_commit must be a full Git object ID")
    if not isinstance(expected_base, str) or not _SHA.fullmatch(expected_base):
        raise WorkspaceError("expected_base must be a full Git object ID")
    if type(max_files) is not int or not 1 <= max_files <= 10000:
        raise WorkspaceError("max_files must be in 1..10000")
    if type(max_bytes) is not int or not 1 <= max_bytes <= 512 * 1024 * 1024:
        raise WorkspaceError("max_bytes must be in 1..512 MiB")
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise WorkspaceError("timeout must be in 1..600 seconds")

    try:
        repo = Path(repository).expanduser().resolve(strict=True)
        git_dir = repo / ".git"
        git_info = git_dir.lstat()
    except OSError as exc:
        raise WorkspaceError("repository must be an existing dedicated checkout") from exc
    if (not repo.is_dir() or stat.S_ISLNK(git_info.st_mode) or not stat.S_ISDIR(git_info.st_mode)
            or not hasattr(os, "getuid") or git_info.st_uid != os.getuid()
            or git_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise WorkspaceError("repository .git must be a real, user-owned, non-group-writable directory")

    resolved_source = _git(repo, "rev-parse", "--verify", f"{source_commit}^{{commit}}", timeout=timeout)
    resolved_base = _git(repo, "rev-parse", "--verify", f"{expected_base}^{{commit}}", timeout=timeout)
    if resolved_source != source_commit or resolved_base != expected_base:
        raise WorkspaceError("commit identifiers did not resolve exactly")
    try:
        ancestry = subprocess.run(
            ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.ext.allow=never",
             "-C", str(repo), "merge-base", "--is-ancestor", expected_base, source_commit],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout, env=_environment(), check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkspaceError("Git ancestry check failed or timed out") from exc
    if ancestry.returncode:
        raise WorkspaceError("source commit is not descended from the expected base")

    raw_tree = _git_bytes_bounded(
        repo, "ls-tree", "-rz", "-r", "--full-tree", source_commit,
        timeout=timeout, max_output_bytes=max_files * 4200,
    )
    records = raw_tree.split(bytes([0]))
    if records and records[-1] == b"":
        records.pop()
    if not records or len(records) > max_files:
        raise WorkspaceError("Git tree is empty or exceeds the configured file-count limit")

    entries: list[tuple[str, str, bool]] = []
    object_ids: list[str] = []
    seen: set[str] = set()
    for record in records:
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, object_type, object_id = metadata.decode("ascii").split(" ")
            path = raw_path.decode("utf-8", errors="strict")
        except (ValueError, UnicodeError) as exc:
            raise WorkspaceError("Git tree contains malformed metadata or a non-UTF-8 path") from exc
        if mode not in {"100644", "100755"} or object_type != "blob" or not re.fullmatch(r"[0-9a-f]{40,64}", object_id):
            raise WorkspaceError("source tree contains a symlink, submodule or unsupported Git object mode")
        _safe_member_path(path)
        if path in seen:
            raise WorkspaceError("Git tree contains duplicate paths")
        seen.add(path)
        entries.append((path, object_id, mode == "100755"))
        object_ids.append(object_id)

    check_input = b"".join(item.encode("ascii") + b"\n" for item in object_ids)
    try:
        checked = subprocess.run(
            ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.ext.allow=never",
             "-C", str(repo), "cat-file", "--batch-check"],
            input=check_input, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, env=_environment(), check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkspaceError("Git blob size verification failed or timed out") from exc
    if checked.returncode:
        raise WorkspaceError("Git blob size verification failed")
    sizes: list[int] = []
    try:
        lines = checked.stdout.splitlines()
        if len(lines) != len(entries):
            raise ValueError("blob count mismatch")
        for line, (_, object_id, _) in zip(lines, entries):
            found_id, object_type, size_text = line.decode("ascii").split(" ")
            size = int(size_text)
            if found_id != object_id or object_type != "blob" or size < 0:
                raise ValueError("invalid blob metadata")
            sizes.append(size)
    except (ValueError, UnicodeError) as exc:
        raise WorkspaceError("Git returned invalid blob metadata") from exc
    total_bytes = sum(sizes)
    if total_bytes > max_bytes:
        raise WorkspaceError("source tree exceeds the configured byte limit")

    workspace_root = git_dir / "tab-workspaces"
    _private_directory(workspace_root, create=True)
    workspace = Path(tempfile.mkdtemp(prefix=task_id + ".", dir=workspace_root))
    os.chmod(workspace, 0o700)
    process: subprocess.Popen[bytes] | None = None
    writer: threading.Thread | None = None
    timer: threading.Timer | None = None
    manifest_path: Path | None = None
    writer_errors: list[BaseException] = []
    manifest_files: list[dict[str, object]] = []
    try:
        process = subprocess.Popen(
            ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.ext.allow=never",
             "-C", str(repo), "cat-file", "--batch"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=_environment(),
        )
        if process.stdin is None or process.stdout is None:
            raise WorkspaceError("Git blob stream pipes are unavailable")

        def kill_if_running() -> None:
            if process is not None and process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass

        timer = threading.Timer(timeout, kill_if_running)
        timer.daemon = True
        timer.start()

        def feed_objects() -> None:
            try:
                process.stdin.write(check_input)
                process.stdin.close()
            except (BrokenPipeError, OSError) as exc:
                writer_errors.append(exc)

        writer = threading.Thread(target=feed_objects, name="tab-cat-file-input", daemon=True)
        writer.start()
        for (path, object_id, executable), size in zip(entries, sizes):
            header = process.stdout.readline(256)
            try:
                found_id, object_type, size_text = header.decode("ascii").rstrip("\n").split(" ")
                found_size = int(size_text)
            except (ValueError, UnicodeError) as exc:
                raise WorkspaceError("Git returned an invalid blob stream header") from exc
            if found_id != object_id or object_type != "blob" or found_size != size:
                raise WorkspaceError("Git blob stream does not match the verified tree")
            blob_sha256 = _write_blob(workspace, path, process.stdout, size, executable=executable)
            manifest_files.append({
                "path": path, "sha256": blob_sha256, "size": size, "executable": executable,
            })
            if process.stdout.read(1) != b"\n":
                raise WorkspaceError("Git blob stream separator is invalid")
        writer.join(timeout=timeout)
        if writer.is_alive() or writer_errors:
            raise WorkspaceError("Git blob input stream did not complete")
        try:
            return_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.wait()
            raise WorkspaceError("Git blob stream timed out") from exc
        if return_code:
            raise WorkspaceError("Git blob stream failed")
        manifest = {
            "schema": "TAB-workspace-manifest-v1",
            "task_id": task_id,
            "source_commit": source_commit,
            "expected_base": expected_base,
            "file_count": len(entries),
            "total_bytes": total_bytes,
            "files": manifest_files,
        }
        manifest_payload = (
            json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + chr(10)
        ).encode("utf-8")
        manifest_path = workspace_root / (workspace.name + ".manifest.json")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(manifest_path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(manifest_payload)
            stream.flush()
            os.fsync(stream.fileno())
        return WorkspaceReceipt(
            task_id=task_id, source_commit=source_commit, expected_base=expected_base,
            path=str(workspace), file_count=len(entries), total_bytes=total_bytes,
            manifest_path=str(manifest_path),
            manifest_sha256=hashlib.sha256(manifest_payload).hexdigest(),
        )
    except WorkspaceError:
        shutil.rmtree(workspace, ignore_errors=True)
        if manifest_path is not None:
            manifest_path.unlink(missing_ok=True)
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        shutil.rmtree(workspace, ignore_errors=True)
        if manifest_path is not None:
            manifest_path.unlink(missing_ok=True)
        raise WorkspaceError("workspace could not be safely materialized") from exc
    except BaseException:
        shutil.rmtree(workspace, ignore_errors=True)
        if manifest_path is not None:
            manifest_path.unlink(missing_ok=True)
        raise
    finally:
        if timer is not None:
            timer.cancel()
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        if process is not None and process.stdout is not None:
            process.stdout.close()




def discard_preclaim_workspace(repository: str | Path, receipt: WorkspaceReceipt) -> None:
    """Remove only an intact private snapshot when a remote claim was not attempted.

    Uncertain claim outcomes must never call this helper: the snapshot may be
    needed for supervised recovery of a claim that reached the remote.
    """
    if not isinstance(receipt, WorkspaceReceipt) or not _TASK_ID.fullmatch(receipt.task_id):
        raise WorkspaceError("invalid pre-claim workspace receipt")
    try:
        repo = Path(repository).expanduser().resolve(strict=True)
        git_dir = repo / ".git"
        git_info = git_dir.lstat()
        workspace_root = git_dir / "tab-workspaces"
        _private_directory(workspace_root, create=False)
        workspace = Path(receipt.path)
        manifest = Path(receipt.manifest_path)
        workspace_info = workspace.lstat()
        manifest_info = manifest.lstat()
    except OSError as exc:
        raise WorkspaceError("pre-claim workspace cleanup target is unavailable") from exc
    if (not stat.S_ISDIR(git_info.st_mode) or stat.S_ISLNK(git_info.st_mode)
            or git_info.st_uid != os.getuid()
            or workspace.parent != workspace_root
            or not workspace.name.startswith(receipt.task_id + ".")
            or manifest != workspace_root / (workspace.name + ".manifest.json")
            or not stat.S_ISDIR(workspace_info.st_mode) or stat.S_ISLNK(workspace_info.st_mode)
            or workspace_info.st_uid != os.getuid() or workspace_info.st_mode & 0o077
            or not stat.S_ISREG(manifest_info.st_mode) or stat.S_ISLNK(manifest_info.st_mode)
            or manifest_info.st_uid != os.getuid() or manifest_info.st_nlink != 1
            or manifest_info.st_mode & 0o077 or manifest_info.st_size > 4 * 1024 * 1024):
        raise WorkspaceError("pre-claim workspace cleanup target failed private-path validation")
    try:
        descriptor = os.open(manifest, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            payload = stream.read(4 * 1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise WorkspaceError("pre-claim workspace manifest could not be verified") from exc
    if (opened.st_ino != manifest_info.st_ino or opened.st_dev != manifest_info.st_dev
            or opened.st_nlink != 1 or opened.st_uid != os.getuid() or opened.st_mode & 0o077
            or opened.st_size != manifest_info.st_size or after.st_ino != opened.st_ino
            or after.st_size != opened.st_size
            or hashlib.sha256(payload).hexdigest() != receipt.manifest_sha256):
        raise WorkspaceError("pre-claim workspace manifest changed; cleanup refused")
    try:
        shutil.rmtree(workspace)
        manifest.unlink()
    except OSError as exc:
        raise WorkspaceError("pre-claim workspace cleanup was incomplete") from exc


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise WorkspaceError("workspace manifest contains duplicate JSON keys")
        result[key] = value
    return result


def _read_manifest(path: Path, expected_sha256: str) -> dict[str, object]:
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise WorkspaceError("expected manifest digest must be a full lowercase SHA-256")
    try:
        info = path.lstat()
    except OSError as exc:
        raise WorkspaceError("workspace manifest is unavailable") from exc
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077
            or info.st_size > 4 * 1024 * 1024):
        raise WorkspaceError("workspace manifest must be a bounded private regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                    or opened.st_nlink != 1 or opened.st_mode & 0o077
                    or opened.st_ino != info.st_ino or opened.st_dev != info.st_dev):
                raise WorkspaceError("workspace manifest changed during open")
            payload = stream.read(4 * 1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
            if opened.st_ino != after.st_ino or opened.st_size != after.st_size:
                raise WorkspaceError("workspace manifest changed while being read")
    except OSError as exc:
        raise WorkspaceError("workspace manifest could not be read safely") from exc
    if len(payload) > 4 * 1024 * 1024 or hashlib.sha256(payload).hexdigest() != expected_sha256:
        raise WorkspaceError("workspace manifest digest or size mismatch")
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"), object_pairs_hook=_unique_json_pairs)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise WorkspaceError("workspace manifest is not valid strict JSON") from exc
    if not isinstance(value, dict):
        raise WorkspaceError("workspace manifest root must be an object")
    required = {"schema", "task_id", "source_commit", "expected_base", "file_count", "total_bytes", "files"}
    if set(value) != required or value.get("schema") != "TAB-workspace-manifest-v1":
        raise WorkspaceError("workspace manifest schema or fields are invalid")
    if (not isinstance(value["task_id"], str) or not _TASK_ID.fullmatch(value["task_id"])
            or not isinstance(value["source_commit"], str) or not _SHA.fullmatch(value["source_commit"])
            or not isinstance(value["expected_base"], str) or not _SHA.fullmatch(value["expected_base"])):
        raise WorkspaceError("workspace manifest identity is invalid")
    if (type(value["file_count"]) is not int or value["file_count"] < 1
            or type(value["total_bytes"]) is not int or value["total_bytes"] < 0
            or not isinstance(value["files"], list) or len(value["files"]) != value["file_count"]):
        raise WorkspaceError("workspace manifest counts are invalid")
    seen: set[str] = set()
    total = 0
    for item in value["files"]:
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "size", "executable"}:
            raise WorkspaceError("workspace manifest file entry is invalid")
        path_value = item["path"]
        if not isinstance(path_value, str):
            raise WorkspaceError("workspace manifest path is invalid")
        _safe_member_path(path_value)
        if path_value in seen:
            raise WorkspaceError("workspace manifest contains duplicate paths")
        seen.add(path_value)
        if (not isinstance(item["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
                or type(item["size"]) is not int or item["size"] < 0
                or type(item["executable"]) is not bool):
            raise WorkspaceError("workspace manifest file metadata is invalid")
        total += item["size"]
    if total != value["total_bytes"]:
        raise WorkspaceError("workspace manifest total size is inconsistent")
    return value


def inspect_workspace_changes(
    workspace: str | Path,
    manifest_path: str | Path,
    *,
    expected_manifest_sha256: str,
    expected_task_id: str | None = None,
    expected_source_commit: str | None = None,
    expected_base: str | None = None,
    max_files: int = 5000,
    max_bytes: int = 50 * 1024 * 1024,
) -> WorkspaceDiff:
    """Compare a workspace to its trusted baseline manifest without executing files.

    The expected manifest digest must come from the caller's trusted local receipt.
    This detects accidental/tampered content changes only while that digest remains
    trustworthy; a same-UID process with access to .git is not an OS security boundary.
    """
    if type(max_files) is not int or not 1 <= max_files <= 10000:
        raise WorkspaceError("max_files must be in 1..10000")
    if type(max_bytes) is not int or not 1 <= max_bytes <= 512 * 1024 * 1024:
        raise WorkspaceError("max_bytes must be in 1..512 MiB")
    root = Path(workspace).expanduser()
    manifest = Path(manifest_path).expanduser()
    try:
        root_info = root.lstat()
        parent = root.parent
        parent_info = parent.lstat()
        git_dir = parent.parent
        git_info = git_dir.lstat()
        manifest_info = manifest.lstat()
    except OSError as exc:
        raise WorkspaceError("workspace or manifest path is unavailable") from exc
    if (not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode)
            or root_info.st_uid != os.getuid() or root_info.st_mode & 0o077):
        raise WorkspaceError("workspace root must be a user-owned private directory")
    if (parent.name != "tab-workspaces" or git_dir.name != ".git"
            or not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
            or parent_info.st_uid != os.getuid() or parent_info.st_mode & 0o077
            or not stat.S_ISDIR(git_info.st_mode) or stat.S_ISLNK(git_info.st_mode)
            or git_info.st_uid != os.getuid() or git_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise WorkspaceError("workspace is not inside a trusted private .git/tab-workspaces directory")
    if (manifest.parent != parent or manifest.name != root.name + ".manifest.json"
            or not stat.S_ISREG(manifest_info.st_mode) or stat.S_ISLNK(manifest_info.st_mode)):
        raise WorkspaceError("manifest is not the matching sidecar for this workspace")
    value = _read_manifest(manifest, expected_manifest_sha256)
    if root.name.split(".", 1)[0] != value["task_id"]:
        raise WorkspaceError("workspace task ID does not match its manifest")
    if expected_task_id is not None and value["task_id"] != expected_task_id:
        raise WorkspaceError("workspace task ID does not match the trusted receipt")
    if expected_source_commit is not None and value["source_commit"] != expected_source_commit:
        raise WorkspaceError("workspace source commit does not match the trusted receipt")
    if expected_base is not None and value["expected_base"] != expected_base:
        raise WorkspaceError("workspace base commit does not match the trusted receipt")
    baseline = {item["path"]: item for item in value["files"]}

    current: dict[str, dict[str, object]] = {}
    total_bytes = 0
    stack: list[tuple[Path, str]] = [(root, "")]

    while stack:
        directory, prefix = stack.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as exc:
            raise WorkspaceError("workspace directory could not be scanned") from exc
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            _safe_member_path(relative)
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise WorkspaceError("workspace entry metadata is unavailable") from exc
            if stat.S_ISLNK(info.st_mode):
                raise WorkspaceError("workspace contains a symlink")
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise WorkspaceError("workspace entry ownership or permissions are unsafe")
            if stat.S_ISDIR(info.st_mode):
                stack.append((Path(entry.path), relative))
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise WorkspaceError("workspace contains a special file or hardlink")
            if len(current) >= max_files:
                raise WorkspaceError("workspace exceeds the configured file-count limit")
            total_bytes += info.st_size
            if total_bytes > max_bytes:
                raise WorkspaceError("workspace exceeds the configured byte limit")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(entry.path, flags)
                digest = hashlib.sha256()
                with os.fdopen(descriptor, "rb") as stream:
                    before = os.fstat(stream.fileno())
                    if (before.st_dev != info.st_dev or before.st_ino != info.st_ino
                            or before.st_uid != os.getuid() or before.st_nlink != 1):
                        raise WorkspaceError("workspace file changed during inspection")
                    while True:
                        chunk = stream.read(_CHUNK)
                        if not chunk:
                            break
                        digest.update(chunk)
                    after = os.fstat(stream.fileno())
            except OSError as exc:
                raise WorkspaceError("workspace file could not be read safely") from exc
            if (before.st_dev != after.st_dev or before.st_ino != after.st_ino
                    or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
                    or before.st_mode != after.st_mode or after.st_size != info.st_size):
                raise WorkspaceError("workspace changed while it was being inspected")
            current[relative] = {
                "sha256": digest.hexdigest(),
                "size": after.st_size,
                "executable": bool(after.st_mode & 0o111),
            }
    if len(current) > max_files or len(baseline) > max_files:
        raise WorkspaceError("workspace manifest exceeds the configured file-count limit")
    if value["total_bytes"] > max_bytes:
        raise WorkspaceError("workspace baseline exceeds the configured byte limit")
    added = sorted(set(current) - set(baseline))
    deleted = sorted(set(baseline) - set(current))
    modified = sorted(
        path for path in set(current) & set(baseline)
        if any(current[path][key] != baseline[path][key] for key in ("sha256", "size", "executable"))
    )
    present_changes = sorted((*added, *modified))
    return WorkspaceDiff(
        tuple(added), tuple(modified), tuple(deleted),
        tuple((path, str(current[path]["sha256"])) for path in present_changes),
    )
