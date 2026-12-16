"""Idempotent GitHub PR comment publisher for bounded TAB audit summaries.

This publisher never pushes source code. It posts a redacted report comment and
removes only the tab:ready queue label after the comment is verified.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, build_opener

from .pr_queue import _NoRedirect, _OWNER_RE, _REPO_RE, _TOKEN_RE, PrQueueError
from .pr_worktree import _safe_ref


_MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_COMMENT_BYTES = 16 * 1024
_MAX_COMMENT_PAGES = 5
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_ALLOWED_AUDIT_STATUSES = {"passed", "findings", "blocked"}


@dataclass(frozen=True)
class PrPublishResult:
    status: str
    comment_url: str | None
    ready_label_removed: bool
    error: str | None = None


def _count_statuses(items: Any) -> dict[str, int]:
    counts = {"passed": 0, "failed": 0, "blocked": 0, "skipped": 0}
    if not isinstance(items, list) or len(items) > 500:
        raise PrQueueError("audit report status list is invalid")
    for item in items:
        if not isinstance(item, dict):
            raise PrQueueError("audit report status entry is invalid")
        status = item.get("status")
        if status not in counts:
            raise PrQueueError("audit report contains an unknown check status")
        counts[status] += 1
    return counts


def build_redacted_report_comment(
    *,
    owner: str,
    repo: str,
    number: int,
    head_ref: str,
    head_sha: str,
    base_ref: str,
    base_sha: str,
    report: dict[str, Any],
    auditor_version: str = "2026.12.14-r3.5.4",
    devtools_result: dict[str, Any] | None = None,
) -> str:
    """Build a bounded comment using only allowlisted metadata and counts."""
    if not isinstance(owner, str) or not _OWNER_RE.fullmatch(owner):
        raise PrQueueError("invalid repository selector")
    if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
        raise PrQueueError("invalid repository selector")
    if type(number) is not int or number < 1:
        raise PrQueueError("invalid pull request number")
    if not _safe_ref(head_ref) or head_ref in {"main", "master"}:
        raise PrQueueError("invalid PR head ref")
    if not isinstance(head_sha, str) or not _SHA_RE.fullmatch(head_sha):
        raise PrQueueError("invalid PR head SHA")
    if not isinstance(base_sha, str) or not _SHA_RE.fullmatch(base_sha):
        raise PrQueueError("invalid PR base SHA")
    if not _safe_ref(base_ref):
        raise PrQueueError("invalid PR base ref")
    if not isinstance(auditor_version, str) or not re.fullmatch(r"20[0-9]{2}\.[0-9]{2}\.[0-9]{2}-r[0-9]+(?:\.[0-9]+)*", auditor_version):
        raise PrQueueError("invalid trusted auditor version")
    if not isinstance(report, dict) or report.get("schema") != "TAB-repository-audit-v1":
        raise PrQueueError("unexpected audit report schema")
    status = report.get("status")
    if status not in _ALLOWED_AUDIT_STATUSES:
        raise PrQueueError("unexpected audit report status")
    checks = _count_statuses(report.get("checks"))
    findings = report.get("findings")
    if not isinstance(findings, list) or len(findings) > 10000:
        raise PrQueueError("audit report findings list is invalid")
    inventory = report.get("inventory")
    if not isinstance(inventory, dict):
        raise PrQueueError("audit report inventory is invalid")
    files = inventory.get("files")
    directories = inventory.get("directories")
    total_bytes = inventory.get("bytes")
    skipped = inventory.get("skipped")
    numeric = (files, directories, total_bytes, skipped)
    if any(type(value) is not int or value < 0 for value in numeric):
        raise PrQueueError("audit report inventory counters are invalid")

    secret_scan = report.get("secret_scan")
    if not isinstance(secret_scan, dict):
        raise PrQueueError("audit report secret scan summary is invalid")
    scan_counts = [
        secret_scan.get("scanned_files"),
        secret_scan.get("skipped_binary_files"),
        secret_scan.get("compressed_files_scanned"),
    ]
    if any(type(value) is not int or value < 0 for value in scan_counts):
        raise PrQueueError("audit report secret scan counters are invalid")

    devtools_profile = "none"
    devtools_lines: list[str] = []
    if devtools_result is not None:
        if not isinstance(devtools_result, dict) or devtools_result.get("schema") != "TAB-devtools-v1":
            raise PrQueueError("unexpected devtools report schema")
        devtools_profile = devtools_result.get("profile_id")
        if devtools_profile not in {"repo-validation", "router-regression", "tab-worker-regression", "ci-all"}:
            raise PrQueueError("devtools profile is not allowlisted")
        devtools_status = devtools_result.get("status")
        if devtools_status not in {"passed", "failed", "blocked"}:
            raise PrQueueError("devtools report status is invalid")
        check_items = devtools_result.get("checks", [])
        if not isinstance(check_items, (list, tuple)) or len(check_items) > 4:
            raise PrQueueError("devtools check list is invalid")
        check_summaries = []
        allowed_check_ids = {"repo-validate", "router-tests", "tab-worker-tests", "worktree-integrity"}
        for check in check_items:
            if not isinstance(check, dict) or check.get("check_id") not in allowed_check_ids:
                raise PrQueueError("devtools check entry is invalid")
            check_status = check.get("status")
            if check_status not in {"passed", "failed", "blocked"}:
                raise PrQueueError("devtools check status is invalid")
            exit_code = check.get("exit_code")
            if exit_code is not None and type(exit_code) is not int:
                raise PrQueueError("devtools exit code is invalid")
            check_summaries.append(
                f"{check['check_id']}:{check_status}" +
                (f"(exit {exit_code})" if exit_code is not None else "")
            )
        devtools_lines = [
            f"- Test profile: {devtools_profile} — {devtools_status}",
            f"- Test checks: {', '.join(check_summaries) if check_summaries else 'none completed'}",
        ]

    marker = f"<!-- termoose-tab-report-v1 pr={number} head={head_sha} base={base_sha} auditor={auditor_version} profile={devtools_profile} -->"
    body = "\n".join([
        marker,
        "## TAB — verifica read-only",
        "",
        f"- Repository: {owner}/{repo}",
        f"- Pull request: #{number}",
        f"- Branch verificato: {head_ref}",
        f"- Commit verificato: {head_sha}",
        f"- Base verificata: {base_ref} ({base_sha})",
        f"- Esito audit: **{status}**",
        f"- Inventario: {files} file, {directories} directory, {total_bytes} byte; skipped: {skipped}",
        f"- Check: {checks['passed']} passed, {checks['failed']} failed, {checks['blocked']} blocked, {checks['skipped']} skipped",
        f"- Finding: {len(findings)}",
        f"- Secret scan: {scan_counts[0]} file analizzati, {scan_counts[1]} binari saltati, {scan_counts[2]} archivi compressi analizzati",
        *devtools_lines,
        "",
        "Il report è legato allo SHA indicato. I dettagli sensibili e i percorsi dei file non sono inclusi in questo commento.",
        "L'audit è euristico e non costituisce una garanzia di assenza di segreti o vulnerabilità.",
    ])
    if len(body.encode("utf-8")) > _MAX_COMMENT_BYTES:
        raise PrQueueError("redacted audit comment exceeded the local size limit")
    return body


def _safe_endpoint_label(path: str) -> str:
    """Map internally constructed API paths to non-sensitive endpoint labels."""
    route = path.split("?", 1)[0]
    if re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/[1-9][0-9]*", route):
        return "pull-request"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/issues/[1-9][0-9]*/comments", route):
        return "issue-comments"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/issues/[1-9][0-9]*/labels(?:/[^/]+)?", route):
        return "issue-labels"
    return "other"


def _safe_request_id(headers: Any) -> str | None:
    value = headers.get("X-GitHub-Request-Id", "") if hasattr(headers, "get") else ""
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9-]{1,64}", value):
        return value
    return None


def _safe_github_error_message(exc: HTTPError, token: str) -> str:
    """Extract only GitHub's bounded JSON message; never expose raw error bodies."""
    try:
        raw = exc.read(4096)
        payload = json.loads(raw.decode("utf-8"))
    except (AttributeError, OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        payload = None
    message = payload.get("message") if isinstance(payload, dict) else None
    if not isinstance(message, str) or not message.strip():
        return "no structured GitHub error message"
    message = message.replace(token, "[REDACTED]")
    message = re.sub(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
        "[REDACTED]",
        message,
    )
    message = " ".join("".join(ch for ch in message if ch.isprintable()).split())
    return message[:240] or "no structured GitHub error message"


class GitHubPrReportPublisher:
    """Publish a redacted PR audit comment, then remove only tab:ready."""

    def __init__(
        self,
        *,
        owner: str,
        repo: str,
        token: str,
        timeout_seconds: int = 10,
        opener: Any | None = None,
    ):
        if not isinstance(owner, str) or not _OWNER_RE.fullmatch(owner):
            raise PrQueueError("invalid repository selector")
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise PrQueueError("invalid repository selector")
        if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
            raise PrQueueError("invalid dedicated fine-grained PAT")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 30:
            raise PrQueueError("timeout_seconds must be in 1..30")
        self.owner = owner
        self.repo = repo
        self.repository = f"{owner}/{repo}"
        self.token = token
        self.timeout_seconds = timeout_seconds
        self.opener = opener or build_opener(_NoRedirect())

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[Any, Any]:
        if method not in {"GET", "POST", "DELETE"}:
            raise PrQueueError("unsupported GitHub API method")
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = Request(
            "https://api.github.com" + path,
            data=body,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Termoose-TAB-PR-Report",
                **({"Content-Type": "application/json"} if body is not None else {}),
            },
            method=method,
        )
        try:
            response = self.opener.open(request, timeout=self.timeout_seconds)
            with response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
                headers = response.headers
        except HTTPError as exc:
            if method == "DELETE" and exc.code == 404:
                return None, {"status": 404}
            endpoint = _safe_endpoint_label(path)
            request_id = _safe_request_id(exc.headers)
            message = _safe_github_error_message(exc, self.token)
            request_ref = request_id if request_id is not None else "unavailable"
            raise PrQueueError(
                f"GitHub API {method} {endpoint} returned HTTP {exc.code}; "
                f"request_id={request_ref}; message={message}"
            ) from None
        except (URLError, TimeoutError, OSError):
            raise PrQueueError("GitHub report publication request failed or timed out") from None
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise PrQueueError("GitHub report publication response exceeded its size limit")
        if method == "DELETE":
            return None, {"status": 204}
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PrQueueError("GitHub report publication returned invalid JSON") from None
        return decoded, headers

    def _find_comment(self, number: int, marker: str, expected_body: str) -> tuple[str, str | None]:
        found_url: str | None = None
        found = 0
        for page in range(1, _MAX_COMMENT_PAGES + 1):
            path = f"/repos/{quote(self.owner, safe='')}/{quote(self.repo, safe='')}/issues/{number}/comments?per_page=100&page={page}"
            payload, headers = self._request("GET", path)
            if not isinstance(payload, list) or len(payload) > 100:
                raise PrQueueError("GitHub PR comments response has an invalid shape")
            for item in payload:
                if not isinstance(item, dict) or not isinstance(item.get("body"), str):
                    raise PrQueueError("GitHub PR comment entry has an invalid shape")
                if marker in item["body"]:
                    found += 1
                    if item["body"] != expected_body:
                        return "conflict", None
                    url = item.get("html_url")
                    if not isinstance(url, str) or not url.startswith(
                        f"https://github.com/{self.repository}/pull/{number}#issuecomment-"
                    ):
                        return "conflict", None
                    found_url = url
            link = headers.get("Link", "") if hasattr(headers, "get") else ""
            has_next = isinstance(link, str) and 'rel="next"' in link
            if not has_next:
                break
            if page == _MAX_COMMENT_PAGES:
                raise PrQueueError("GitHub PR comment history exceeds the bounded lookup window")
        if found > 1:
            return "conflict", None
        if found == 1:
            return "found", found_url
        return "missing", None

    def _verify_current_pr(
        self, *, number: int, head_ref: str, head_sha: str, base_ref: str, base_sha: str,
    ) -> bool:
        path = f"/repos/{quote(self.owner, safe='')}/{quote(self.repo, safe='')}/pulls/{number}"
        payload, _ = self._request("GET", path)
        if not isinstance(payload, dict) or payload.get("state") != "open" or payload.get("draft") is not True:
            raise PrQueueError("PR is no longer an open draft")
        base = payload.get("base")
        head = payload.get("head")
        if not isinstance(base, dict) or not isinstance(head, dict):
            raise PrQueueError("current PR refs are unavailable")
        base_repo = base.get("repo")
        head_repo = head.get("repo")
        if (not isinstance(base_repo, dict) or base_repo.get("full_name") != self.repository
                or not isinstance(head_repo, dict) or head_repo.get("full_name") != self.repository):
            raise PrQueueError("current PR no longer targets the allowlisted repository")
        if (base.get("ref") != base_ref or base.get("sha") != base_sha
                or head.get("ref") != head_ref or head.get("sha") != head_sha):
            raise PrQueueError("PR head or base changed during verification")
        labels = payload.get("labels")
        if not isinstance(labels, list):
            raise PrQueueError("current PR labels are unavailable")
        names = {item.get("name") for item in labels if isinstance(item, dict) and isinstance(item.get("name"), str)}
        return "tab:ready" in names

    def publish(
        self,
        *,
        number: int,
        head_ref: str,
        head_sha: str,
        base_ref: str,
        base_sha: str,
        report: dict[str, Any],
        auditor_version: str = "2026.12.14-r3.5.4",
        devtools_result: dict[str, Any] | None = None,
    ) -> PrPublishResult:
        body = build_redacted_report_comment(
            owner=self.owner, repo=self.repo, number=number,
            head_ref=head_ref, head_sha=head_sha, base_ref=base_ref, base_sha=base_sha,
            report=report, auditor_version=auditor_version, devtools_result=devtools_result,
        )
        marker = body.split("\n", 1)[0]
        try:
            ready_label_present = self._verify_current_pr(
                number=number, head_ref=head_ref, head_sha=head_sha,
                base_ref=base_ref, base_sha=base_sha,
            )
            state, comment_url = self._find_comment(number, marker, body)
        except PrQueueError as exc:
            return PrPublishResult("uncertain", None, False, str(exc))
        if state == "conflict":
            return PrPublishResult("uncertain", None, False, "existing report marker conflicts")
        if state == "missing":
            if not ready_label_present:
                return PrPublishResult("uncertain", None, False, "PR is not marked tab:ready")
            path = f"/repos/{quote(self.owner, safe='')}/{quote(self.repo, safe='')}/issues/{number}/comments"
            try:
                payload, _ = self._request("POST", path, {"body": body})
            except PrQueueError as exc:
                return PrPublishResult("uncertain", None, False, str(exc))
            expected_prefix = f"https://github.com/{self.repository}/pull/{number}#issuecomment-"
            if (not isinstance(payload, dict) or type(payload.get("id")) is not int
                    or payload["id"] < 1 or payload.get("body") != body
                    or not isinstance(payload.get("html_url"), str)
                    or not payload["html_url"].startswith(expected_prefix)):
                return PrPublishResult("uncertain", None, False, "GitHub comment response could not be verified")
            comment_url = payload["html_url"]

        try:
            still_ready = self._verify_current_pr(
                number=number, head_ref=head_ref, head_sha=head_sha,
                base_ref=base_ref, base_sha=base_sha,
            )
        except PrQueueError as exc:
            return PrPublishResult("partial", comment_url, False, str(exc))
        if not still_ready and ready_label_present:
            return PrPublishResult("partial", comment_url, False, "PR readiness changed after comment publication")
        if not still_ready:
            return PrPublishResult(
                status="already_published" if state == "found" else "published",
                comment_url=comment_url,
                ready_label_removed=True,
            )

        label_path = (
            f"/repos/{quote(self.owner, safe='')}/{quote(self.repo, safe='')}"
            f"/issues/{number}/labels/{quote('tab:ready', safe='')}"
        )
        try:
            self._request("DELETE", label_path)
        except PrQueueError as exc:
            return PrPublishResult("partial", comment_url, False, str(exc))
        try:
            ready_after_delete = self._verify_current_pr(
                number=number, head_ref=head_ref, head_sha=head_sha,
                base_ref=base_ref, base_sha=base_sha,
            )
        except PrQueueError as exc:
            # A new head may have appeared between the final pre-delete check and DELETE.
            # Re-queue the PR so the new commit is not silently lost.
            try:
                requeue_path = (
                    f"/repos/{quote(self.owner, safe='')}/{quote(self.repo, safe='')}"
                    f"/issues/{number}/labels"
                )
                requeued, _ = self._request("POST", requeue_path, {"labels": ["tab:ready"]})
                if not isinstance(requeued, list) or not any(
                    isinstance(item, dict) and item.get("name") == "tab:ready" for item in requeued
                ):
                    raise PrQueueError("re-queued PR label could not be verified")
            except PrQueueError as requeue_error:
                return PrPublishResult("partial", comment_url, True, str(requeue_error))
            return PrPublishResult("partial", comment_url, False, str(exc))
        if ready_after_delete:
            return PrPublishResult("partial", comment_url, False, "tab:ready label could not be removed")
        return PrPublishResult(
            status="already_published" if state == "found" else "published",
            comment_url=comment_url,
            ready_label_removed=True,
        )
