"""One-shot read-only PR verifier: intake, exact worktree and trusted audit."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
from typing import Any

from .pr_audit import (PrAuditError, report_exit_code_matches,
                       run_trusted_auditor_preflight, run_trusted_readonly_audit)
from .pr_queue import GitHubPrQueueClient, PrQueueError, read_dedicated_token
from .pr_worktree import PrWorktreeError, PrWorktreeManager
from .pr_report_publisher import GitHubPrReportPublisher
from .tab_devtools import (TAB_DEVTOOLS_EXECUTION_GATE_PASSED, DevtoolsError,
                           available_profiles, run_profile)


_TRUSTED_AUDITOR_VERSIONS = ("2026.12.13-r3.5.3", "2026.12.14-r3.5.4")
_MAX_PR_COUNT = 3
_ALLOWED_REPOSITORY = "example-org/example-repo"


def _emit(value: dict[str, Any], exit_code: int) -> int:
    print(json.dumps(value, ensure_ascii=False, sort_keys=True))
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="One-shot TAB PR verifier; read-only by default; fixed PR-code checks require a separate local OS/egress gate and explicit opt-in"
    )
    parser.add_argument("--repository", required=True, help="allowlisted owner/name")
    parser.add_argument("--token-file", required=True, type=Path,
                        help="private read-only fine-grained PAT file for queue and Git fetch")
    parser.add_argument("--publisher-token-file", type=Path,
                        default=Path("~/.config/termoose/github-pr-publisher.token"),
                        help="separate least-privilege PAT file; read only with --publish-report")
    parser.add_argument("--base-ref", action="append", dest="base_refs",
                        help="allowlisted PR base branch; may be repeated (default: main)")
    parser.add_argument("--max-prs", type=int, default=1)
    parser.add_argument("--api-timeout-seconds", type=int, default=10)
    parser.add_argument("--git-timeout-seconds", type=int, default=30)
    parser.add_argument("--audit-timeout-seconds", type=int, default=300)
    parser.add_argument("--check-profile", choices=tuple(available_profiles()),
                        help="optional fixed test profile; requires --execute-checks")
    parser.add_argument("--execute-checks", action="store_true",
                        help="request fixed-profile execution; also requires the static local OS/egress gate to be open")
    parser.add_argument("--publish-report", action="store_true",
                        help="explicitly publish a redacted report comment and remove tab:ready")
    parser.add_argument("--auditor-version", choices=_TRUSTED_AUDITOR_VERSIONS,
                        default="2026.12.14-r3.5.4")
    args = parser.parse_args(argv)

    try:
        if args.repository != _ALLOWED_REPOSITORY:
            raise PrQueueError("repository is not in the local Termoose allowlist")
        if "/" not in args.repository:
            raise PrQueueError("repository must use owner/name form")
        owner, repo = args.repository.split("/", 1)
        if not owner or not repo or "/" in repo:
            raise PrQueueError("repository must use owner/name form")
        if args.check_profile and not args.execute_checks:
            raise PrQueueError("--check-profile requires explicit --execute-checks")
        if args.execute_checks and not args.check_profile:
            raise PrQueueError("--execute-checks requires a fixed --check-profile")
        if args.execute_checks and TAB_DEVTOOLS_EXECUTION_GATE_PASSED is not True:
            raise PrQueueError(
                "fixed PR-code execution is hard-disabled until OS isolation and egress are verified and authorized"
            )
        if type(args.max_prs) is not int or not 1 <= args.max_prs <= _MAX_PR_COUNT:
            raise PrQueueError(f"max-prs must be in 1..{_MAX_PR_COUNT}")
        if type(args.api_timeout_seconds) is not int or not 1 <= args.api_timeout_seconds <= 30:
            raise PrQueueError("api-timeout-seconds must be in 1..30")
        if type(args.git_timeout_seconds) is not int or not 1 <= args.git_timeout_seconds <= 60:
            raise PrQueueError("git-timeout-seconds must be in 1..60")
        if type(args.audit_timeout_seconds) is not int or not 1 <= args.audit_timeout_seconds <= 600:
            raise PrQueueError("audit-timeout-seconds must be in 1..600")

        base_refs = tuple(args.base_refs or ["main"])
        token = read_dedicated_token(args.token_file)
        client = GitHubPrQueueClient(
            owner=owner, repo=repo, token=token,
            timeout_seconds=args.api_timeout_seconds,
        )
        queue = client.list_ready(allowed_base_refs=base_refs)
        if queue.truncated:
            return _emit({
                "schema": "TAB-pr-verifier-v1",
                "status": "blocked",
                "reason": "GitHub PR queue is paginated; no candidate was processed",
                "repository": queue.repository,
                "scanned": queue.scanned,
                "candidate_count": len(queue.candidates),
                "truncated": True,
                "execution": "not-performed",
                "source_code_execution": "not-performed",
                "goose": "not-invoked",
                "github_mutations": "none",
            }, 2)
        if len(queue.candidates) > args.max_prs:
            return _emit({
                "schema": "TAB-pr-verifier-v1",
                "status": "blocked",
                "reason": "candidate count exceeds the one-shot local budget",
                "repository": queue.repository,
                "scanned": queue.scanned,
                "candidate_count": len(queue.candidates),
                "max_prs": args.max_prs,
                "execution": "not-performed",
                "goose": "not-invoked",
                "github_mutations": "none",
            }, 2)
        if not queue.candidates:
            return _emit({
                "schema": "TAB-pr-verifier-v1",
                "status": "idle",
                "repository": queue.repository,
                "scanned": queue.scanned,
                "candidate_count": 0,
                "execution": "not-performed",
                "goose": "not-invoked",
                "github_mutations": "none",
            }, 0)

        home = Path(os.environ.get("HOME", "")).expanduser()
        if not home.is_absolute():
            raise PrQueueError("HOME must be absolute")
        trusted_root = home / ".local" / "opt" / "termoose-auditor" / args.auditor_version
        preflight = run_trusted_auditor_preflight(
            trusted_auditor_root=trusted_root,
            timeout_seconds=args.audit_timeout_seconds,
        )
        if preflight.status != "passed":
            return _emit({
                "schema": "TAB-pr-verifier-v1",
                "status": "blocked",
                "reason": "trusted auditor audit-only doctor/self-test preflight did not pass",
                "repository": queue.repository,
                "candidate_count": len(queue.candidates),
                "auditor_version": args.auditor_version,
                "auditor_preflight": asdict(preflight),
                "execution": "not-performed",
                "source_code_execution": "not-performed",
                "goose": "not-invoked",
                "github_mutations": "none",
            }, 2)
        prepared_candidates = []
        for candidate in queue.candidates:
            manager = None
            try:
                manager = PrWorktreeManager(
                    home=home,
                    owner=owner,
                    repo=repo,
                    timeout_seconds=args.git_timeout_seconds,
                    allowed_base_refs=base_refs,
                    fetch_token=token,
                )
                worktree = manager.prepare(
                    number=candidate.number,
                    head_ref=candidate.head_ref,
                    head_sha=candidate.head_sha,
                    base_ref=candidate.base_ref,
                    base_sha=candidate.base_sha,
                )
                prepared_candidates.append((candidate, worktree, None))
            except (PrWorktreeError, OSError, ValueError) as exc:
                prepared_candidates.append((candidate, None, str(exc)))
            finally:
                manager = None

        # All Git fetches are complete. Drop read credentials before any
        # PR-controlled audit/check subprocess is started.
        client.token = None
        token = None

        publisher = None
        pending_publications = []
        results = []
        aggregate = "passed"
        for candidate, worktree, prepare_error in prepared_candidates:
            if prepare_error is not None or worktree is None:
                results.append({
                    "pull_request": asdict(candidate),
                    "status": "blocked",
                    "error": prepare_error or "PR worktree preparation returned no worktree",
                })
                aggregate = "blocked"
                continue
            try:
                audit = run_trusted_readonly_audit(
                    worktree=worktree.path,
                    trusted_auditor_root=trusted_root,
                    base_sha=candidate.base_sha,
                    timeout_seconds=args.audit_timeout_seconds,
                )
                item = {
                    "pull_request": asdict(candidate),
                    "worktree": str(worktree.path),
                    "worktree_head_sha": worktree.head_sha,
                    "audit": {
                        "status": audit.status,
                        "exit_code": audit.exit_code,
                        "duration_ms": audit.duration_ms,
                        "output_bytes": audit.output_bytes,
                        "error": audit.error,
                        "report": audit.report,
                    },
                }
                report_status = audit.report.get("status") if audit.report is not None else None
                audit_consistent = (
                    audit.status == "completed"
                    and audit.report is not None
                    and report_exit_code_matches("audit", report_status, audit.exit_code)
                )
                if not audit_consistent or report_status == "blocked":
                    aggregate = "blocked"
                elif report_status != "passed" and aggregate != "blocked":
                    aggregate = "findings"
                devtools_result = None
                if args.check_profile and audit_consistent and report_status != "blocked":
                    try:
                        devtools_result = run_profile(
                            worktree=worktree.path,
                            expected_head_sha=candidate.head_sha,
                            profile_id=args.check_profile,
                            timeout_seconds=args.audit_timeout_seconds,
                            execution_authorized=args.execute_checks,
                        )
                        item["devtools"] = asdict(devtools_result)
                        if devtools_result.status == "blocked":
                            aggregate = "blocked"
                        elif devtools_result.status == "failed" and aggregate != "blocked":
                            aggregate = "failed"
                    except DevtoolsError as exc:
                        devtools_result = {
                            "schema": "TAB-devtools-v1",
                            "status": "blocked",
                            "profile_id": args.check_profile,
                            "error": str(exc),
                            "credentials_passed": "none",
                            "goose": "not-invoked",
                        }
                        item["devtools"] = devtools_result
                        aggregate = "blocked"
                elif args.check_profile:
                    item["devtools"] = {
                        "schema": "TAB-devtools-v1",
                        "status": "not-run",
                        "profile_id": args.check_profile,
                        "reason": "read-only audit did not complete or report/exit-code consistency check failed",
                    }

                if args.publish_report and audit_consistent and audit.report is not None:
                    pending_publications.append((item, candidate, audit.report, devtools_result))
            except (PrAuditError, OSError, ValueError) as exc:
                item = {
                    "pull_request": asdict(candidate),
                    "status": "blocked",
                    "error": str(exc),
                }
                aggregate = "blocked"
            results.append(item)

        if args.publish_report and pending_publications:
            try:
                # Load the write-capable credential only after all PR-controlled
                # audit/check subprocesses have completed.
                publisher_token = read_dedicated_token(args.publisher_token_file)
            except PrQueueError as exc:
                aggregate = "blocked"
                for item, _candidate, _report, _devtools in pending_publications:
                    item["publication"] = {"status": "blocked", "error": str(exc)}
            else:
                publisher = GitHubPrReportPublisher(
                    owner=owner, repo=repo, token=publisher_token,
                    timeout_seconds=args.api_timeout_seconds,
                )
                for item, candidate, report, devtools_result in pending_publications:
                    publication = publisher.publish(
                        number=candidate.number,
                        head_ref=candidate.head_ref,
                        head_sha=candidate.head_sha,
                        base_ref=candidate.base_ref,
                        base_sha=candidate.base_sha,
                        report=report,
                        auditor_version=args.auditor_version,
                        devtools_result=(
                            asdict(devtools_result) if devtools_result is not None
                            and not isinstance(devtools_result, dict) else devtools_result
                        ),
                    )
                    item["publication"] = asdict(publication)
                    if publication.status not in {"published", "already_published"} or not publication.ready_label_removed:
                        aggregate = "blocked"

        return _emit({
            "schema": "TAB-pr-verifier-v1",
            "status": aggregate,
            "repository": queue.repository,
            "scanned": queue.scanned,
            "candidate_count": len(queue.candidates),
            "auditor_version": args.auditor_version,
            "auditor_preflight": asdict(preflight),
            "results": results,
            "execution": "audit-and-fixed-checks" if any(item.get("devtools", {}).get("checks") for item in results if isinstance(item.get("devtools"), dict)) else "read-only-audit",
            "source_code_execution": "repository validation/tests executed" if any(item.get("devtools", {}).get("checks") for item in results if isinstance(item.get("devtools"), dict)) else "not-performed",
            "goose": "not-invoked",
            "github_mutations": "conditional PR report comment and tab:ready label removal" if publisher is not None else "none",
            "report_publication_enabled": publisher is not None,
            "local_worktrees_retained": True,
        }, 0 if aggregate in {"passed", "idle"} else 1)
    except PrQueueError as exc:
        return _emit({
            "schema": "TAB-pr-verifier-v1",
            "status": "blocked",
            "error": str(exc),
            "execution": "not-performed",
            "source_code_execution": "not-performed",
            "goose": "not-invoked",
            "github_mutations": "none",
        }, 2)


if __name__ == "__main__":
    raise SystemExit(main())
