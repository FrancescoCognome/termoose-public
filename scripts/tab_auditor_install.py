"""Install the pinned TAB auditor bundle into a new private versioned directory.

This is an explicit local installation step. It never activates the bundle,
changes shell configuration, writes to the source checkout, or invokes Goose.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tempfile
from typing import Any

if __package__:
    from .tab_auditor_deploy import (
        DeploymentPlanError,
        _git,
        _read_manifest,
        _reject_symlink_components,
        _validate_manifest,
        build_dry_run,
    )
else:
    from tab_auditor_deploy import (
        DeploymentPlanError,
        _git,
        _read_manifest,
        _reject_symlink_components,
        _validate_manifest,
        build_dry_run,
    )

INSTALL_SCHEMA = "TAB-auditor-install-v1"


def _ensure_private_parent(parent: Path, home: Path) -> None:
    resolved_home = home.resolve(strict=True)
    resolved_parent = parent.resolve(strict=False)
    if resolved_parent == resolved_home or resolved_home not in resolved_parent.parents:
        raise DeploymentPlanError("installation parent must be below the current user's home")
    relative = resolved_parent.relative_to(resolved_home)
    current = resolved_home
    for part in relative.parts:
        current = current / part
        try:
            os.mkdir(current, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise DeploymentPlanError("private installation parent could not be created") from exc
        try:
            info = current.lstat()
        except OSError as exc:
            raise DeploymentPlanError("installation parent could not be inspected") from exc
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or info.st_mode & 0o022):
            raise DeploymentPlanError("installation parent must contain user-owned real directories not writable by others")


def _git_blob(git: str, repository: Path, item: dict[str, Any]) -> bytes:
    data = _git(git, repository, ("cat-file", "blob", item["git_blob_sha1"]))
    digest = hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()
    if len(data) != item["size_bytes"] or digest != item["git_blob_sha1"]:
        raise DeploymentPlanError("pinned runtime blob failed its size or content hash")
    return data


def install_bundle(
    repository: str | os.PathLike[str],
    manifest_path: str | os.PathLike[str],
    destination: str | os.PathLike[str],
    *,
    home: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Install verified Git blobs into a new private versioned directory."""
    repo_path = Path(repository).expanduser()
    _reject_symlink_components(repo_path)
    repo = repo_path.resolve(strict=True)
    manifest_file = Path(manifest_path).expanduser()
    target = Path(destination).expanduser()
    user_home = Path(home).expanduser().resolve(strict=True) if home is not None else Path.home().resolve(strict=True)

    # Reuse the full dry-run verifier before creating any directory or file.
    plan = build_dry_run(repo, manifest_file, target)
    manifest = _read_manifest(manifest_file)
    if manifest.get("preflight") != {
        "doctor_profile": "audit-only",
        "self_test_profile": "audit-only",
        "report_persistence": "disabled",
    }:
        raise DeploymentPlanError("R3.5.3 installation requires audit-only preflight and disabled report persistence")
    version, commit, tree, files, total = _validate_manifest(manifest)
    expected_parent = user_home / ".local" / "opt" / "termoose-auditor"
    if target.parent.resolve(strict=False) != expected_parent.resolve(strict=False):
        raise DeploymentPlanError("R3.5.3 destination must be below ~/.local/opt/termoose-auditor")
    _ensure_private_parent(target.parent, user_home)

    lock_path = target.parent / ("." + version + ".install.lock")
    lock_fd: int | None = None
    staging: Path | None = None
    lock_identity: tuple[int, int] | None = None
    try:
        lock_fd = os.open(
            lock_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        lock_info = os.fstat(lock_fd)
        lock_identity = (lock_info.st_dev, lock_info.st_ino)
        os.write(lock_fd, (version + "\n").encode("ascii"))
        os.fsync(lock_fd)

        if target.exists() or target.is_symlink():
            raise DeploymentPlanError("versioned destination appeared during installation; overwrite is forbidden")

        staging = Path(tempfile.mkdtemp(prefix="." + version + ".staging-", dir=target.parent))
        git = shutil.which("git")
        if git is None:
            raise DeploymentPlanError("Git executable not found")
        git = str(Path(git).resolve(strict=True))

        for item in files:
            relative = PurePosixPath(item["path"])
            output = staging.joinpath(*relative.parts)
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            data = _git_blob(git, repo, item)
            fd = os.open(
                output,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())

        # Verify the staging tree before publishing the versioned directory.
        installed_files = 0
        installed_bytes = 0
        for item in files:
            path = staging.joinpath(*PurePosixPath(item["path"]).parts)
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o077):
                raise DeploymentPlanError("staged runtime file has unsafe type, owner or permissions")
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                data = stream.read(item["size_bytes"] + 1)
                after = os.fstat(stream.fileno())
            digest = hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()
            if (before.st_ino != info.st_ino or before.st_dev != info.st_dev
                    or after.st_ino != before.st_ino or after.st_dev != before.st_dev
                    or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns
                    or len(data) != item["size_bytes"] or digest != item["git_blob_sha1"]):
                raise DeploymentPlanError("staged runtime file failed post-write verification")
            installed_files += 1
            installed_bytes += len(data)

        if installed_files != len(files) or installed_bytes != total:
            raise DeploymentPlanError("staged runtime file inventory does not match the manifest")
        if target.exists() or target.is_symlink():
            raise DeploymentPlanError("versioned destination appeared before publication; overwrite is forbidden")
        os.rename(staging, target)
        staging = None
        return {
            "schema": INSTALL_SCHEMA,
            "status": "installed",
            "version": version,
            "source_commit": commit,
            "package_tree_git_sha1": tree,
            "destination": str(target),
            "files": installed_files,
            "files_total_bytes": installed_bytes,
            "directory_mode": "0700",
            "file_mode": "0600",
            "activation": "not-performed",
            "repository_mutations": "none",
            "network": "not-used",
            "goose": "not-invoked",
            "execution": "not-performed",
            "dry_run_status": plan["status"],
        }
    except (OSError, ValueError) as exc:
        if isinstance(exc, DeploymentPlanError):
            raise
        raise DeploymentPlanError("pinned auditor bundle installation failed safely") from exc
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging)
        if lock_fd is not None:
            os.close(lock_fd)
        if lock_identity is not None:
            try:
                current = lock_path.lstat()
                if (current.st_dev, current.st_ino) == lock_identity and stat.S_ISREG(current.st_mode):
                    lock_path.unlink()
            except FileNotFoundError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install a verified TAB auditor bundle; never activate it")
    parser.add_argument("--repo", required=True, help="absolute source checkout root containing the pinned Git object")
    parser.add_argument("--manifest", required=True, help="absolute pinned R3.5.3 manifest path")
    parser.add_argument("--destination", required=True, help="new absolute versioned directory below HOME")
    parser.add_argument("--install", action="store_true", required=True, help="explicitly install the verified bundle")
    args = parser.parse_args(argv)
    try:
        repo = Path(args.repo).expanduser()
        manifest = Path(args.manifest).expanduser()
        result = install_bundle(repo, manifest, Path(args.destination).expanduser())
    except (DeploymentPlanError, OSError, UnicodeError) as exc:
        print(json.dumps({
            "schema": INSTALL_SCHEMA, "status": "blocked",
            "error": str(exc), "repository_mutations": "none",
            "network": "not-used", "goose": "not-invoked",
        }, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
