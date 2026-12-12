"""Read-only validator and dry-run planner for the TAB auditor bundle.

This tool never installs, copies, activates, deletes, or writes files. It verifies
a pinned Git package tree and prints the exact future versioned destination plan.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import signal
import shutil
import stat
import subprocess
import time
from typing import Any

SCHEMA = "TAB-auditor-deployment-manifest-v1"
PLAN_SCHEMA = "TAB-auditor-deployment-dry-run-v1"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_GIT_OUTPUT = 256 * 1024
MAX_FILES = 100
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024


class DeploymentPlanError(RuntimeError):
    """Bundle manifest or dry-run target violates a deployment invariant."""


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _environment(git: str) -> dict[str, str]:
    return {
        "PATH": str(Path(git).parent) + os.pathsep + os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "GIT_ATTR_NOSYSTEM": "1",
        # A partial clone may otherwise trigger an implicit promisor fetch.
        # Dry-run verification must consume only objects already present locally.
        "GIT_ALLOW_PROTOCOL": "file",
        "LC_ALL": "C",
        "LANG": "C",
    }


def _git(git: str, root: Path, args: tuple[str, ...]) -> bytes:
    argv = [git, "-c", "core.hooksPath=" + os.devnull,
            "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
            "-C", str(root), *args]
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=_environment(git), shell=False,
            close_fds=True, start_new_session=True,
        )
    except OSError as exc:
        raise DeploymentPlanError("local Git verification could not start") from exc
    output = bytearray()
    selector = selectors.DefaultSelector()
    completed = False
    try:
        assert proc.stdout is not None
        selector.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 5.0
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DeploymentPlanError("local Git verification timed out")
            for key, _ in selector.select(min(0.1, remaining)):
                chunk = os.read(key.fileobj.fileno(), min(65536, MAX_GIT_OUTPUT + 1 - len(output)))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                output.extend(chunk)
                if len(output) > MAX_GIT_OUTPUT:
                    raise DeploymentPlanError("local Git output exceeded its hard bound")
        remaining = deadline - time.monotonic()
        if remaining <= 0 or proc.wait(timeout=remaining) != 0:
            raise DeploymentPlanError(
                "local Git verification returned a non-zero status for "
                + " ".join(args[:3])
            )
        completed = True
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DeploymentPlanError("bounded local Git verification failed or timed out") from exc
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


def _reject_symlink_components(path: Path) -> None:
    if not path.is_absolute():
        raise DeploymentPlanError("path must be absolute")
    for component in (Path(path.anchor), *path.parents[::-1], path):
        if component == Path(path.anchor):
            continue
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise DeploymentPlanError("path component could not be inspected") from exc
        if stat.S_ISLNK(info.st_mode):
            raise DeploymentPlanError("path contains a symbolic link")


def _read_manifest(path: Path) -> dict[str, Any]:
    _reject_symlink_components(path)
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != os.getuid() or info.st_size > MAX_MANIFEST_BYTES):
            raise DeploymentPlanError("manifest must be a bounded user-owned regular file")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
            after = os.fstat(stream.fileno())
        if (len(raw) != info.st_size or len(raw) > MAX_MANIFEST_BYTES
                or before.st_ino != info.st_ino or before.st_dev != info.st_dev
                or before.st_mtime_ns != info.st_mtime_ns
                or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns):
            raise DeploymentPlanError("manifest changed during read")
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_pairs)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        if isinstance(exc, DeploymentPlanError):
            raise
        raise DeploymentPlanError("manifest could not be read as strict bounded JSON") from exc
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        raise DeploymentPlanError("unsupported deployment manifest schema")
    return value


def _validate_manifest(value: dict[str, Any]) -> tuple[str, str, str, list[dict[str, Any]], int]:
    version = value.get("version")
    commit = value.get("source_commit")
    tree = value.get("package_tree_git_sha1")
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", version):
        raise DeploymentPlanError("invalid bundle version")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40,64}", commit):
        raise DeploymentPlanError("invalid source commit pin")
    if not isinstance(tree, str) or not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise DeploymentPlanError("invalid package tree pin")
    if value.get("hash_algorithm") != "git-object-sha1":
        raise DeploymentPlanError("unsupported package hash algorithm")
    preflight = value.get("preflight")
    if preflight is not None:
        if (not isinstance(preflight, dict)
                or preflight.get("doctor_profile") != "audit-only"
                or preflight.get("self_test_profile") != "audit-only"
                or preflight.get("report_persistence") != "disabled"
                or set(preflight) != {"doctor_profile", "self_test_profile", "report_persistence"}):
            raise DeploymentPlanError("bundle preflight must pin audit-only doctor/self-test with report persistence disabled")
    files = value.get("files")
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise DeploymentPlanError("invalid runtime file list")
    seen: set[str] = set()
    total = 0
    validated: list[dict[str, Any]] = []
    for item in files:
        if not isinstance(item, dict):
            raise DeploymentPlanError("invalid runtime file entry")
        path = item.get("path")
        blob = item.get("git_blob_sha1")
        size = item.get("size_bytes")
        pure = PurePosixPath(path) if isinstance(path, str) else PurePosixPath(".")
        if (not isinstance(path, str) or pure.is_absolute()
                or len(pure.parts) < 3 or pure.parts[:2] != ("coordination", "worker")
                or any(part in {"", ".", ".."} for part in pure.parts)
                or not path.endswith(".py") or path in seen):
            raise DeploymentPlanError("runtime file path is unsafe or duplicated")
        if not isinstance(blob, str) or not re.fullmatch(r"[0-9a-f]{40}", blob):
            raise DeploymentPlanError("invalid Git blob hash")
        if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES:
            raise DeploymentPlanError("runtime file size is outside hard bounds")
        seen.add(path)
        total += size
        if total > MAX_TOTAL_BYTES:
            raise DeploymentPlanError("runtime bundle exceeds total size bound")
        validated.append({"path": path, "git_blob_sha1": blob, "size_bytes": size})
    if type(value.get("files_total_bytes")) is not int or value["files_total_bytes"] != total:
        raise DeploymentPlanError("runtime bundle size total does not match manifest")
    return version, commit, tree, validated, total


def _validate_destination(destination: Path, repository: Path, version: str) -> Path:
    if not destination.is_absolute() or destination.name != version:
        raise DeploymentPlanError("destination must be absolute and end with the pinned bundle version")
    for component in (Path(destination.anchor), *destination.parents[::-1], destination):
        if component == Path(destination.anchor):
            continue
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise DeploymentPlanError("destination path could not be inspected") from exc
        if stat.S_ISLNK(info.st_mode):
            raise DeploymentPlanError("destination path contains a symbolic link")
    resolved = destination.resolve(strict=False)
    if resolved == repository or repository in resolved.parents:
        raise DeploymentPlanError("destination must be outside the source checkout")
    if destination.exists():
        raise DeploymentPlanError("versioned destination already exists; overwrite is forbidden")
    return resolved


def build_dry_run(repository: str | os.PathLike[str], manifest_path: str | os.PathLike[str],
                  destination: str | os.PathLike[str]) -> dict[str, Any]:
    supplied = Path(repository).expanduser()
    _reject_symlink_components(supplied)
    try:
        root = supplied.resolve(strict=True)
        info = root.stat()
    except OSError as exc:
        raise DeploymentPlanError("repository path is unavailable") from exc
    if not root.is_dir() or info.st_uid != os.getuid() or supplied.is_symlink():
        raise DeploymentPlanError("repository root must be a user-owned real directory")
    manifest = _read_manifest(Path(manifest_path).expanduser())
    version, commit, tree, files, total = _validate_manifest(manifest)
    target = _validate_destination(Path(destination).expanduser(), root, version)
    git = shutil.which("git")
    if git is None:
        raise DeploymentPlanError("Git executable not found")
    git = str(Path(git).resolve(strict=True))
    top = _git(git, root, ("rev-parse", "--show-toplevel")).decode("utf-8", "strict").strip()
    if Path(top).resolve(strict=True) != root:
        raise DeploymentPlanError("source path is not the Git checkout root")
    object_type = _git(git, root, ("cat-file", "-t", commit)).decode("ascii", "strict").strip()
    if object_type != "commit":
        raise DeploymentPlanError("pinned source object is not a commit")
    tree_entry = _git(git, root, ("ls-tree", commit, "--", "coordination/worker"))
    try:
        fields = tree_entry.decode("utf-8", "strict").strip().split()
    except UnicodeError as exc:
        raise DeploymentPlanError("pinned worker tree entry is not valid UTF-8") from exc
    if (len(fields) != 4 or fields[0] != "040000" or fields[1] != "tree"
            or fields[3] != "coordination/worker"):
        raise DeploymentPlanError("pinned worker package tree entry is missing or malformed")
    actual_tree = fields[2]
    if actual_tree != tree:
        raise DeploymentPlanError("pinned worker package tree hash does not match")
    listing = _git(git, root, ("ls-tree", "-r", "-l", "-z", commit, "--", "coordination/worker"))
    actual: dict[str, tuple[str, str, int]] = {}
    for record in listing.split(b"\x00"):
        if not record:
            continue
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, kind, blob, size_text = metadata.decode("ascii").split(" ", 3)
            path = raw_path.decode("utf-8", "strict")
            size = int(size_text)
        except (ValueError, UnicodeError) as exc:
            raise DeploymentPlanError("pinned Git tree listing is malformed") from exc
        if mode not in {"100644", "100755"} or kind != "blob":
            raise DeploymentPlanError("package tree contains a non-regular or unsupported entry")
        actual[path] = (blob, mode, size)
    # The pinned tree may contain source modules intentionally excluded from
    # this versioned runtime bundle. The manifest is the explicit install
    # allowlist; require every allowlisted file to exist and match its blob/size.
    # The complete directory tree remains pinned above, so excluded files cannot
    # drift without changing the tree SHA.
    expected_python = {item["path"] for item in files}
    actual_python = {path for path in actual if path.endswith(".py")}
    if not expected_python.issubset(actual_python):
        raise DeploymentPlanError("manifest runtime file is missing from the pinned package")
    for item in files:
        found = actual.get(item["path"])
        if found is None or found[0] != item["git_blob_sha1"] or found[2] != item["size_bytes"]:
            raise DeploymentPlanError("a runtime file does not match its pinned Git blob/size")
    return {
        "schema": PLAN_SCHEMA, "status": "passed", "mode": "dry-run-only",
        "source_commit": commit, "package_tree_git_sha1": tree,
        "destination": str(target), "version": version,
        "files": files, "files_total_bytes": total,
        "write_performed": False, "repository_mutations": "none",
        "network": "not-used", "goose": "not-invoked",
        "execution": "not-performed",
        "next_step": "No installation action exists in this tool; R4 requires separate explicit authorization.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TAB auditor bundle verifier (dry-run only; never installs)")
    parser.add_argument("--repo", required=True, help="absolute source checkout root")
    parser.add_argument("--manifest", help="absolute manifest path; defaults to deployment bundle manifest")
    parser.add_argument("--destination", required=True, help="future absolute versioned install directory")
    parser.add_argument("--dry-run", action="store_true", required=True, help="verify pins and print exact plan; never write")
    args = parser.parse_args(argv)
    try:
        repo = Path(args.repo).expanduser()
        manifest = Path(args.manifest).expanduser() if args.manifest else (
            repo / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-10.json"
        )
        result = build_dry_run(repo, manifest, Path(args.destination).expanduser())
    except (DeploymentPlanError, OSError, UnicodeError) as exc:
        print(json.dumps({"schema": PLAN_SCHEMA, "status": "blocked",
                          "error": str(exc), "write_performed": False,
                          "repository_mutations": "none", "network": "not-used",
                          "goose": "not-invoked"}, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
