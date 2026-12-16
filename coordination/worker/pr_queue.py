"""Read-only GitHub PR queue intake for the ChatGPT-led TAB alpha.

The PR is the work envelope. This module never executes task code, mutates GitHub,
checks out a repository, or invokes Goose.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


_OWNER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$")
_TOKEN_RE = re.compile(r"^github_pat_[A-Za-z0-9_]{20,500}$")
_MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_TOKEN_BYTES = 4096
_MAX_PULL_REQUESTS = 4
_API_ROOT = "https://api.github.com"
_GRAPHQL_ROOT = _API_ROOT + "/graphql"
_GRAPHQL_QUERY = """
query TabReadyPullRequests($query: String!) {
  search(query: $query, type: ISSUE, first: 4) {
    nodes {
      ... on PullRequest {
        number
        title
        url
        state
        isDraft
        labels(first: 20) {
          nodes { name }
          pageInfo { hasNextPage }
        }
        baseRefName
        baseRefOid
        headRefName
        headRefOid
        baseRepository { nameWithOwner }
        headRepository { nameWithOwner }
      }
    }
    pageInfo { hasNextPage }
  }
}
"""


class PrQueueError(RuntimeError):
    """GitHub PR queue could not be read or validated safely."""


class TokenFileError(PrQueueError):
    """Dedicated GitHub token file failed private-file validation."""


@dataclass(frozen=True)
class ReadyPullRequest:
    number: int
    title: str
    url: str
    head_ref: str
    head_sha: str
    base_ref: str
    base_sha: str
    labels: tuple[str, ...]


@dataclass(frozen=True)
class PrQueueSnapshot:
    repository: str
    candidates: tuple[ReadyPullRequest, ...]
    scanned: int
    truncated: bool


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _private_directory(path: Path, *, owner_uid: int) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise TokenFileError("token parent directory is unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != owner_uid or info.st_mode & 0o077):
        raise TokenFileError("token parent directory is not private")


def read_dedicated_token(path: str | Path, *, home: str | Path | None = None) -> str:
    """Read a fine-grained PAT from a private file below HOME without following symlinks."""
    candidate = Path(path).expanduser()
    home_path = Path(home or os.environ.get("HOME", "")).expanduser()
    if not candidate.is_absolute() or not home_path.is_absolute():
        raise TokenFileError("token and HOME paths must be absolute")
    try:
        relative = candidate.relative_to(home_path)
    except ValueError as exc:
        raise TokenFileError("token file must be stored below HOME") from exc
    if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise TokenFileError("invalid token file path")

    uid = os.getuid()
    current = home_path
    _private_directory(current, owner_uid=uid)
    for part in relative.parts[:-1]:
        current = current / part
        _private_directory(current, owner_uid=uid)

    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise TokenFileError("platform does not expose O_NOFOLLOW")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | nofollow
    try:
        fd = os.open(candidate, flags)
    except OSError as exc:
        raise TokenFileError("token file could not be opened safely") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_mode & 0o077 or info.st_nlink != 1
                or info.st_size < 1 or info.st_size > _MAX_TOKEN_BYTES):
            raise TokenFileError("token file failed ownership, mode, link-count or size checks")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_TOKEN_BYTES + 1)
        if len(raw) != info.st_size or len(raw) > _MAX_TOKEN_BYTES:
            raise TokenFileError("token file changed while being read")
    finally:
        os.close(fd)

    try:
        token = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise TokenFileError("token file must contain ASCII text") from exc
    if token.endswith("\r\n"):
        token = token[:-2]
    elif token.endswith("\n"):
        token = token[:-1]
    if not _TOKEN_RE.fullmatch(token):
        raise TokenFileError("token file does not contain a valid fine-grained PAT format")
    return token


def _label_names(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise PrQueueError("GitHub PR labels have an invalid shape")
    names: list[str] = []
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise PrQueueError("GitHub PR label entry has an invalid shape")
        name = item["name"]
        if not 1 <= len(name) <= 100:
            raise PrQueueError("GitHub PR label name is invalid")
        names.append(name)
    return tuple(sorted(set(names)))


def parse_ready_pull_requests(
    payload: Any,
    *,
    owner: str,
    repo: str,
    allowed_base_refs: tuple[str, ...] = ("main",),
    allowed_head_prefixes: tuple[str, ...] = ("feat/", "feature/", "fix/", "docs/", "chore/"),
) -> tuple[ReadyPullRequest, ...]:
    """Filter and validate PR entries normalised from the bounded GitHub GraphQL response."""
    if not _OWNER_RE.fullmatch(owner) or not _REPO_RE.fullmatch(repo):
        raise PrQueueError("invalid repository selector")
    if not isinstance(payload, list) or len(payload) > _MAX_PULL_REQUESTS:
        raise PrQueueError("GitHub PR list has an invalid shape or exceeds the page limit")
    repository = f"{owner}/{repo}"
    ready: list[ReadyPullRequest] = []

    for item in payload:
        if not isinstance(item, dict):
            raise PrQueueError("GitHub PR entry has an invalid shape")
        labels = _label_names(item.get("labels"))
        if "tab:ready" not in labels:
            continue
        if item.get("state") != "open" or item.get("draft") is not True:
            continue
        number = item.get("number")
        if type(number) is not int or number < 1:
            raise PrQueueError("GitHub PR number is invalid")
        title = item.get("title")
        if not isinstance(title, str) or not 1 <= len(title) <= 500:
            raise PrQueueError("GitHub PR title is invalid")
        url = item.get("html_url")
        expected_url = f"https://github.com/{repository}/pull/{number}"
        if url != expected_url:
            raise PrQueueError("GitHub PR URL does not match the allowlisted repository")

        base = item.get("base")
        head = item.get("head")
        if not isinstance(base, dict) or not isinstance(head, dict):
            raise PrQueueError("GitHub PR refs are unavailable")
        base_repo = base.get("repo")
        head_repo = head.get("repo")
        if (not isinstance(base_repo, dict) or base_repo.get("full_name") != repository
                or not isinstance(head_repo, dict) or head_repo.get("full_name") != repository):
            raise PrQueueError("fork-based PRs are not accepted by the local policy")

        base_ref = base.get("ref")
        base_sha = base.get("sha")
        head_ref = head.get("ref")
        head_sha = head.get("sha")
        if (not isinstance(base_ref, str) or base_ref not in allowed_base_refs
                or not isinstance(base_sha, str) or not _SHA_RE.fullmatch(base_sha)):
            raise PrQueueError("PR base ref or SHA is not allowlisted")
        parts = head_ref.split("/") if isinstance(head_ref, str) else []
        unsafe_parts = (not parts or any(part in {"", ".", ".."} or part.startswith(".")
                                         or part.endswith(".") or part.endswith(".lock") for part in parts))
        if (not isinstance(head_ref, str) or not _BRANCH_RE.fullmatch(head_ref) or unsafe_parts
                or ".." in head_ref or "//" in head_ref
                or not any(head_ref.startswith(prefix) for prefix in allowed_head_prefixes)
                or head_ref in {"main", "master"}):
            raise PrQueueError("PR head branch is not allowlisted")
        if not isinstance(head_sha, str) or not _SHA_RE.fullmatch(head_sha):
            raise PrQueueError("PR head SHA is invalid")

        ready.append(ReadyPullRequest(
            number=number,
            title=title,
            url=url,
            head_ref=head_ref,
            head_sha=head_sha,
            base_ref=base_ref,
            base_sha=base_sha,
            labels=labels,
        ))

    return tuple(sorted(ready, key=lambda pr: pr.number))


def _normalise_graphql_pr_response(payload: Any) -> tuple[list[dict[str, Any]], bool]:
    """Convert a bounded, minimal GraphQL response to the validated REST-like shape."""
    if not isinstance(payload, dict) or payload.get("errors"):
        raise PrQueueError("GitHub GraphQL response contains errors or has an invalid shape")
    data = payload.get("data")
    connection = data.get("search") if isinstance(data, dict) else None
    if not isinstance(connection, dict):
        raise PrQueueError("GitHub GraphQL PR search results are unavailable")
    nodes = connection.get("nodes")
    page_info = connection.get("pageInfo")
    if not isinstance(nodes, list) or len(nodes) > _MAX_PULL_REQUESTS:
        raise PrQueueError("GitHub GraphQL PR queue has an invalid shape or exceeds the page limit")
    if not isinstance(page_info, dict) or type(page_info.get("hasNextPage")) is not bool:
        raise PrQueueError("GitHub GraphQL pagination metadata is invalid")

    normalised: list[dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, dict):
            raise PrQueueError("GitHub GraphQL PR entry has an invalid shape")
        labels_connection = node.get("labels")
        if not isinstance(labels_connection, dict):
            raise PrQueueError("GitHub GraphQL PR labels are unavailable")
        labels_page = labels_connection.get("pageInfo")
        labels = labels_connection.get("nodes")
        if (not isinstance(labels_page, dict)
                or type(labels_page.get("hasNextPage")) is not bool
                or labels_page["hasNextPage"]):
            raise PrQueueError("GitHub GraphQL PR labels are truncated or invalid")
        if not isinstance(labels, list):
            raise PrQueueError("GitHub GraphQL PR labels have an invalid shape")
        base_repository = node.get("baseRepository")
        head_repository = node.get("headRepository")
        normalised.append({
            "number": node.get("number"),
            "title": node.get("title"),
            "html_url": node.get("url"),
            "state": node.get("state", "").lower() if isinstance(node.get("state"), str) else None,
            "draft": node.get("isDraft"),
            "labels": labels,
            "base": {
                "ref": node.get("baseRefName"),
                "sha": node.get("baseRefOid"),
                "repo": {
                    "full_name": base_repository.get("nameWithOwner")
                    if isinstance(base_repository, dict) else None
                },
            },
            "head": {
                "ref": node.get("headRefName"),
                "sha": node.get("headRefOid"),
                "repo": {
                    "full_name": head_repository.get("nameWithOwner")
                    if isinstance(head_repository, dict) else None
                },
            },
        })
    return normalised, page_info["hasNextPage"]


class GitHubPrQueueClient:
    """Read-only GitHub GraphQL client; token is never passed to child processes."""

    def __init__(
        self,
        *,
        owner: str,
        repo: str,
        token: str,
        timeout_seconds: int = 10,
        opener: Any | None = None,
    ):
        if not _OWNER_RE.fullmatch(owner) or not _REPO_RE.fullmatch(repo):
            raise PrQueueError("invalid repository selector")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 30:
            raise PrQueueError("timeout_seconds must be in 1..30")
        if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
            raise PrQueueError("invalid dedicated fine-grained PAT")
        self.owner = owner
        self.repo = repo
        self.token = token
        self.timeout_seconds = timeout_seconds
        self.opener = opener or build_opener(_NoRedirect())

    def list_ready(self, *, allowed_base_refs: tuple[str, ...] = ("main",)) -> PrQueueSnapshot:
        repository = f"{self.owner}/{self.repo}"
        body = json.dumps({
            "query": _GRAPHQL_QUERY,
            "variables": {"query": f"repo:{self.owner}/{self.repo} is:pr is:open draft:true label:tab:ready"},
        }).encode("utf-8")
        request = Request(
            _GRAPHQL_ROOT,
            data=body,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Termoose-TAB-PR-Queue",
            },
            method="POST",
        )
        try:
            response = self.opener.open(request, timeout=self.timeout_seconds)
            with response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            # Never include response body or request headers in diagnostics.
            raise PrQueueError(f"GitHub API request failed with HTTP {exc.code}") from None
        except (URLError, TimeoutError, OSError) as exc:
            raise PrQueueError("GitHub API request failed or timed out") from None
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise PrQueueError("GitHub PR response exceeded the local size limit")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PrQueueError("GitHub PR response was not valid bounded UTF-8 JSON") from None
        normalised, truncated = _normalise_graphql_pr_response(payload)
        candidates = parse_ready_pull_requests(
            normalised,
            owner=self.owner,
            repo=self.repo,
            allowed_base_refs=allowed_base_refs,
        )
        return PrQueueSnapshot(
            repository=repository,
            candidates=candidates,
            scanned=len(normalised),
            truncated=truncated,
        )
