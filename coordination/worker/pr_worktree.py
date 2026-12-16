"""Create exact-commit, private Git worktrees for read-only PR verification."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess

from .pr_queue import _TOKEN_RE


_OWNER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$")
_MAX_GIT_OUTPUT = 4096


class PrWorktreeError(RuntimeError):
    """PR worktree preparation failed closed."""


@dataclass(frozen=True)
class PreparedPrWorktree:
    number: int
    path: Path
    head_sha: str
    base_sha: str
    head_ref: str
    base_ref: str


def _safe_ref(value: str) -> bool:
    if not isinstance(value, str) or not _BRANCH_RE.fullmatch(value):
        return False
    parts = value.split("/")
    return not (
        any(part in {"", ".", ".."} or part.startswith(".")
            or part.endswith(".") or part.endswith(".lock") for part in parts)
        or ".." in value or "//" in value or "@{" in value
    )


def _ensure_private_dir(path: Path, *, owner_uid: int) -> None:
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        raise PrWorktreeError("private TAB directory could not be created") from exc
    try:
        info = path.lstat()
    except OSError as exc:
        raise PrWorktreeError("private TAB directory is unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != owner_uid or info.st_mode & 0o077):
        raise PrWorktreeError("private TAB directory failed owner, type or mode checks")


class PrWorktreeManager:
    """Fetch one PR ref into a dedicated bare mirror and create a detached worktree."""

    def __init__(
        self,
        *,
        home: str | Path,
        owner: str,
        repo: str,
        git_executable: str = "git",
        timeout_seconds: int = 30,
        allowed_base_refs: tuple[str, ...] = ("main",),
        allowed_head_prefixes: tuple[str, ...] = ("feat/", "feature/", "fix/", "docs/", "chore/"),
        fetch_token: str | None = None,
    ):
        self.home = Path(home).expanduser()
        if (not self.home.is_absolute() or not isinstance(owner, str) or not _OWNER_RE.fullmatch(owner)
                or not isinstance(repo, str) or not _REPO_RE.fullmatch(repo)):
            raise PrWorktreeError("invalid HOME or repository selector")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
            raise PrWorktreeError("timeout_seconds must be in 1..60")
        if not isinstance(git_executable, str) or not git_executable or "/" in git_executable:
            raise PrWorktreeError("git executable must be a PATH-resolved name")
        self.owner = owner
        self.repo = repo
        self.repository = f"{owner}/{repo}"
        self.git_executable = git_executable
        if (not isinstance(allowed_base_refs, tuple) or not allowed_base_refs
                or any(not _safe_ref(item) for item in allowed_base_refs)):
            raise PrWorktreeError("allowed_base_refs must be a non-empty tuple of safe refs")
        if (not isinstance(allowed_head_prefixes, tuple) or not allowed_head_prefixes
                or any(not isinstance(item, str) or not item.endswith("/") for item in allowed_head_prefixes)):
            raise PrWorktreeError("allowed_head_prefixes must be a non-empty tuple of branch prefixes")
        if fetch_token is not None and (not isinstance(fetch_token, str) or not _TOKEN_RE.fullmatch(fetch_token)):
            raise PrWorktreeError("fetch token is not a valid fine-grained PAT")
        self.fetch_token = fetch_token
        self.allowed_base_refs = allowed_base_refs
        self.allowed_head_prefixes = allowed_head_prefixes
        self.timeout_seconds = timeout_seconds
        self.uid = os.getuid()
        self.root = self.home / ".local" / "share" / "termoose" / "tab"
        self.mirror = self.root / "mirror.git"
        self.worktrees = self.root / "worktrees"

    def _ensure_layout(self) -> None:
        _ensure_private_dir(self.home, owner_uid=self.uid)
        current = self.home
        for part in (".local", "share", "termoose", "tab", "worktrees"):
            current = current / part
            _ensure_private_dir(current, owner_uid=self.uid)

    def _env(self) -> dict[str, str]:
        env = {
            "HOME": str(self.home),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "https",
        }
        for key in ("PATH", "TMPDIR", "LANG", "LC_ALL"):
            value = os.environ.get(key)
            if value:
                env[key] = value
        return env

    def _git(self, *args: str, git_dir: bool = True, include_fetch_token: bool = False) -> bytes:
        prefix = [self.git_executable]
        if git_dir:
            prefix.extend(["--git-dir", str(self.mirror)])
        prefix.extend(["-c", "protocol.ext.allow=never",
                       "-c", "core.hooksPath=/dev/null",
                       "-c", "credential.helper="])
        env = self._env()
        if include_fetch_token and self.fetch_token is not None:
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
            basic_payload = base64.b64encode(
                f"x-access-token:{self.fetch_token}".encode("ascii")
            ).decode("ascii")
            env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: Basic {basic_payload}"
        try:
            result = subprocess.run(
                [*prefix, *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise PrWorktreeError("bounded Git operation failed or timed out") from None
        if result.returncode != 0:
            raise PrWorktreeError("bounded Git operation returned a failure status")
        if len(result.stdout) > _MAX_GIT_OUTPUT:
            raise PrWorktreeError("Git output exceeded the local bound")
        return result.stdout

    def _ensure_mirror(self) -> None:
        try:
            info = self.mirror.lstat()
        except FileNotFoundError:
            self._git("init", "--bare", str(self.mirror), git_dir=False)
            try:
                self.mirror.chmod(0o700)
                info = self.mirror.lstat()
            except OSError:
                raise PrWorktreeError("bare mirror could not be secured") from None
        except OSError:
            raise PrWorktreeError("bare mirror is unavailable") from None
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != self.uid or info.st_mode & 0o077):
            raise PrWorktreeError("bare mirror failed owner, type or mode checks")

        bare = self._git("rev-parse", "--is-bare-repository").decode("ascii", "strict").strip()
        if bare != "true":
            raise PrWorktreeError("local mirror is not a bare repository")
        expected_url = f"https://github.com/{self.repository}.git"
        try:
            actual_url = self._git("remote", "get-url", "origin").decode("utf-8").strip()
        except PrWorktreeError:
            self._git("remote", "add", "origin", expected_url)
            actual_url = self._git("remote", "get-url", "origin").decode("utf-8").strip()
        if actual_url != expected_url:
            raise PrWorktreeError("bare mirror origin does not match the repository allowlist")

    def _verify_existing_worktree(self, destination: Path, expected_head: str) -> None:
        try:
            info = destination.lstat()
        except OSError:
            raise PrWorktreeError("PR worktree destination is unavailable") from None
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != self.uid or info.st_mode & 0o077):
            raise PrWorktreeError("PR worktree failed owner, type or mode checks")
        git_marker = destination / ".git"
        try:
            marker_info = git_marker.lstat()
        except OSError:
            raise PrWorktreeError("PR worktree Git marker is unavailable") from None
        if (not stat.S_ISREG(marker_info.st_mode) or stat.S_ISLNK(marker_info.st_mode)
                or marker_info.st_uid != self.uid or marker_info.st_nlink != 1):
            raise PrWorktreeError("PR worktree Git marker failed validation")

        def run_git(*args: str) -> bytes:
            try:
                result = subprocess.run(
                    [self.git_executable, "-C", str(destination), *args],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, env=self._env(),
                    timeout=self.timeout_seconds, check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                raise PrWorktreeError("PR worktree verification failed or timed out") from None
            if result.returncode != 0 or len(result.stdout) > _MAX_GIT_OUTPUT:
                raise PrWorktreeError("PR worktree verification returned an invalid result")
            return result.stdout

        try:
            top = Path(run_git("rev-parse", "--show-toplevel").decode("utf-8", "strict").strip()).resolve(strict=True)
            git_dir = Path(run_git("rev-parse", "--git-dir").decode("utf-8", "strict").strip()).resolve(strict=True)
            head = run_git("rev-parse", "--verify", "HEAD").decode("ascii", "strict").strip()
            status = run_git("status", "--porcelain", "--untracked-files=all")
            expected_top = destination.resolve(strict=True)
            expected_git_root = self.mirror.resolve(strict=True)
            git_dir.relative_to(expected_git_root)
        except (OSError, UnicodeDecodeError, ValueError):
            raise PrWorktreeError("PR worktree identity could not be verified") from None
        if top != expected_top or head != expected_head:
            raise PrWorktreeError("PR worktree identity or HEAD does not match the requested commit")
        if status:
            raise PrWorktreeError("PR worktree is not clean")

    def prepare(
        self,
        *,
        number: int,
        head_ref: str,
        head_sha: str,
        base_ref: str,
        base_sha: str,
    ) -> PreparedPrWorktree:
        if type(number) is not int or number < 1:
            raise PrWorktreeError("invalid pull request number")
        if (not _safe_ref(head_ref) or not _safe_ref(base_ref)
                or base_ref not in self.allowed_base_refs
                or not any(head_ref.startswith(prefix) for prefix in self.allowed_head_prefixes)
                or not isinstance(head_sha, str) or not _SHA_RE.fullmatch(head_sha)
                or not isinstance(base_sha, str) or not _SHA_RE.fullmatch(base_sha)):
            raise PrWorktreeError("PR ref or commit SHA failed local allowlist validation")
        if head_ref in {"main", "master"}:
            raise PrWorktreeError("protected branch cannot be used as PR head")

        self._ensure_layout()
        self._ensure_mirror()

        head_target = f"refs/tab/pulls/{number}"
        base_target = f"refs/tab/bases/{base_ref}"
        try:
            self._git(
                "fetch", "--quiet", "--no-tags", "--depth=1", "origin",
                f"+refs/pull/{number}/head:{head_target}",
                f"+refs/heads/{base_ref}:{base_target}",
                include_fetch_token=True,
            )
        finally:
            # The fetch-only credential is not retained for checkout/audit commands.
            self.fetch_token = None
        fetched_head = self._git("rev-parse", "--verify", f"{head_target}^{{commit}}").decode("ascii").strip()
        fetched_base = self._git("rev-parse", "--verify", f"{base_target}^{{commit}}").decode("ascii").strip()
        if fetched_head != head_sha or fetched_base != base_sha:
            raise PrWorktreeError("GitHub PR head/base changed or did not match the fetched commit")

        destination = self.worktrees / f"pr-{number}-{head_sha[:12]}"
        if destination.exists() or destination.is_symlink():
            self._verify_existing_worktree(destination, head_sha)
        else:
            self._git("worktree", "add", "--detach", "--quiet", str(destination), head_sha)
            try:
                destination.chmod(0o700)
            except OSError:
                raise PrWorktreeError("created PR worktree could not be secured") from None
            self._verify_existing_worktree(destination, head_sha)

        return PreparedPrWorktree(
            number=number,
            path=destination,
            head_sha=head_sha,
            base_sha=base_sha,
            head_ref=head_ref,
            base_ref=base_ref,
        )
