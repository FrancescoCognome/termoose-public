from __future__ import annotations

from contextlib import redirect_stdout
from pathlib import Path
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from coordination.worker import pr_verifier_cli
from coordination.worker.pr_queue import PrQueueSnapshot, ReadyPullRequest
from coordination.worker.pr_worktree import PreparedPrWorktree
from coordination.worker.pr_audit import AuditorPreflightResult, PrAuditResult
from coordination.worker.pr_report_publisher import PrPublishResult
from coordination.worker.tab_devtools import CheckResult, DevtoolsResult


class PrVerifierCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()
        self.candidate = ReadyPullRequest(
            number=12,
            title="Test feature",
            url="https://github.com/example-org/example-repo/pull/12",
            head_ref="feat/chatgpt/test-feature",
            head_sha="a" * 40,
            base_ref="main",
            base_sha="b" * 40,
            labels=("tab:ready",),
        )
        self.snapshot = PrQueueSnapshot(
            repository="example-org/example-repo",
            candidates=(self.candidate,),
            scanned=1,
            truncated=False,
        )
        self.worktree = PreparedPrWorktree(
            number=12,
            path=self.home / ".local/share/termoose/tab/worktrees/pr-12-aaaaaaaaaaaa",
            head_sha="a" * 40,
            base_sha="b" * 40,
            head_ref=self.candidate.head_ref,
            base_ref="main",
        )
        self.devtools = DevtoolsResult(
            schema="TAB-devtools-v1",
            status="passed",
            profile_id="ci-all",
            run_id="c" * 32,
            commit_sha="a" * 40,
            checks=(CheckResult(
                check_id="repo-validate", status="passed", exit_code=0,
                duration_ms=10, output_bytes=0, output_truncated=False,
                log_path="/private/tab/logs/test.log",
            ),),
            credentials_passed="none",
            source_code_execution="repository validation/tests executed",
            goose="not-invoked",
            note="same UID; no OS sandbox",
        )

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, *, snapshot=None, audit=None, max_prs="1",
               publish=False, publication=None, check_profile=None,
               execute_checks=False, execution_gate=False, publisher_token_error=False,
               worktrees=None, devtools=None, preflight=None):
        output = io.StringIO()
        env_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.home)
        try:
            def read_token(path):
                if Path(path).name == "github-pr-publisher.token":
                    if publisher_token_error:
                        raise pr_verifier_cli.PrQueueError("publisher token unavailable")
                    return "publisher-token"
                return "secret-token"
            with patch.object(pr_verifier_cli, "read_dedicated_token", side_effect=read_token) as token_reader, \
                 patch.object(pr_verifier_cli, "GitHubPrQueueClient") as client_type, \
                 patch.object(pr_verifier_cli, "PrWorktreeManager") as manager_type, \
                 patch.object(pr_verifier_cli, "run_trusted_readonly_audit") as audit_call, \
                 patch.object(pr_verifier_cli, "run_trusted_auditor_preflight") as preflight_call, \
                 patch.object(pr_verifier_cli, "run_profile") as devtools_call, \
                 patch.object(pr_verifier_cli, "TAB_DEVTOOLS_EXECUTION_GATE_PASSED", execution_gate), \
                 patch.object(pr_verifier_cli, "GitHubPrReportPublisher") as publisher_type, \
                 redirect_stdout(output):
                self.token_reader = token_reader
                self.client_type = client_type
                client_type.return_value.list_ready.return_value = snapshot or self.snapshot
                manager_type.return_value.prepare.return_value = self.worktree
                if worktrees is not None:
                    manager_type.return_value.prepare.side_effect = worktrees
                audit_call.return_value = audit or PrAuditResult(
                    status="completed", exit_code=0, duration_ms=20,
                    output_bytes=100,
                    report={"schema": "TAB-repository-audit-v1", "status": "passed"},
                )
                preflight_call.return_value = preflight or AuditorPreflightResult(
                    status="passed",
                    doctor=PrAuditResult(status="completed", exit_code=0, duration_ms=5,
                        output_bytes=80, report={"schema": "TAB-auditor-doctor-v1", "profile": "audit-only", "status": "passed"}),
                    self_test=PrAuditResult(status="completed", exit_code=0, duration_ms=10,
                        output_bytes=90, report={"schema": "TAB-auditor-self-test-v1", "profile": "audit-only", "status": "passed"}),
                )
                devtools_call.return_value = devtools or self.devtools
                publisher_type.return_value.publish.return_value = publication or PrPublishResult(
                    status="published",
                    comment_url="https://github.com/example-org/example-repo/pull/12#issuecomment-99",
                    ready_label_removed=True,
                )
                args = [
                    "--repository", "example-org/example-repo",
                    "--token-file", str(self.home / ".config/token"),
                    "--max-prs", max_prs,
                ]
                if publish:
                    args.append("--publish-report")
                if check_profile:
                    args.extend(["--check-profile", check_profile])
                if execute_checks:
                    args.append("--execute-checks")
                status = pr_verifier_cli.main(args)
        finally:
            if env_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = env_home
        return status, json.loads(output.getvalue()), manager_type, audit_call, devtools_call, publisher_type

    def test_runs_read_only_audit_without_publishing_by_default(self):
        status, result, manager_type, audit_call, devtools_call, publisher_type = self.invoke()
        self.assertEqual(status, 0)
        self.assertEqual(result["schema"], "TAB-pr-verifier-v1")
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["auditor_preflight"]["status"], "passed")
        self.assertEqual(result["auditor_preflight"]["doctor"]["report"]["profile"], "audit-only")
        self.assertEqual(result["auditor_preflight"]["self_test"]["report"]["profile"], "audit-only")
        self.assertEqual(result["results"][0]["worktree_head_sha"], "a" * 40)
        self.assertEqual(result["execution"], "read-only-audit")
        self.assertEqual(result["source_code_execution"], "not-performed")
        self.assertEqual(result["goose"], "not-invoked")
        self.assertEqual(result["github_mutations"], "none")
        self.assertFalse(result["report_publication_enabled"])
        self.assertTrue(result["local_worktrees_retained"])
        self.assertNotIn("secret-token", json.dumps(result))
        manager_type.return_value.prepare.assert_called_once()
        audit_call.assert_called_once_with(
            worktree=self.worktree.path,
            trusted_auditor_root=self.home / ".local" / "opt" / "termoose-auditor" / "2026.12.14-r3.5.4",
            base_sha=self.candidate.base_sha,
            timeout_seconds=300,
        )
        devtools_call.assert_not_called()
        publisher_type.assert_not_called()
        self.assertEqual(self.token_reader.call_count, 1)

    def test_explicit_publish_flag_posts_report_and_removes_ready_label(self):
        status, result, _, _, _, publisher_type = self.invoke(publish=True)
        self.assertEqual(status, 0)
        self.assertTrue(result["report_publication_enabled"])
        self.assertEqual(result["github_mutations"], "conditional PR report comment and tab:ready label removal")
        self.assertEqual(result["results"][0]["publication"]["status"], "published")
        publisher_type.assert_called_once_with(
            owner="example-org", repo="termoose",
            token="publisher-token", timeout_seconds=10,
        )
        self.assertEqual(self.token_reader.call_count, 2)
        self.assertEqual(Path(self.token_reader.call_args_list[0].args[0]).name, "token")
        self.assertEqual(Path(self.token_reader.call_args_list[1].args[0]).name, "github-pr-publisher.token")
        publisher_type.return_value.publish.assert_called_once_with(
            number=12,
            head_ref=self.candidate.head_ref,
            head_sha=self.candidate.head_sha,
            base_ref="main",
            base_sha=self.candidate.base_sha,
            report={"schema": "TAB-repository-audit-v1", "status": "passed"},
            auditor_version="2026.12.14-r3.5.4",
            devtools_result=None,
        )

    def test_missing_publisher_token_blocks_publication_after_checks(self):
        status, result, _, audit_call, _, publisher_type = self.invoke(
            publish=True, publisher_token_error=True,
        )
        self.assertEqual(status, 1)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["results"][0]["publication"]["status"], "blocked")
        self.assertIn("publisher token unavailable", result["results"][0]["publication"]["error"])
        self.client_type.assert_called_once()
        audit_call.assert_called_once()
        self.assertEqual(self.token_reader.call_count, 2)
        publisher_type.assert_not_called()

    def test_failed_auditor_preflight_blocks_before_worktree_or_audit(self):
        failed = AuditorPreflightResult(
            status="blocked",
            doctor=PrAuditResult(status="completed", exit_code=2, duration_ms=5,
                output_bytes=80, report={"schema": "TAB-auditor-doctor-v1", "profile": "audit-only", "status": "blocked"}),
            self_test=PrAuditResult(status="not-run", exit_code=2, duration_ms=0,
                output_bytes=0, report=None, error="doctor did not pass"),
        )
        status, result, manager_type, audit_call, devtools_call, publisher_type = self.invoke(preflight=failed)
        self.assertEqual(status, 2)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["auditor_preflight"]["status"], "blocked")
        manager_type.assert_not_called()
        audit_call.assert_not_called()
        devtools_call.assert_not_called()
        publisher_type.assert_not_called()

    def test_static_execution_gate_blocks_before_github_intake(self):
        status, result, manager_type, audit_call, devtools_call, publisher_type = self.invoke(
            check_profile="ci-all", execute_checks=True, execution_gate=False,
        )
        self.assertEqual(status, 2)
        self.assertEqual(result["status"], "blocked")
        self.assertIn("OS isolation and egress", result["error"])
        manager_type.assert_not_called()
        audit_call.assert_not_called()
        devtools_call.assert_not_called()
        publisher_type.assert_not_called()

    def test_multiple_candidates_use_fresh_fetch_manager_and_clear_read_token(self):
        second = ReadyPullRequest(
            number=13,
            title="Second feature",
            url="https://github.com/example-org/example-repo/pull/13",
            head_ref="feat/chatgpt/second-feature",
            head_sha="c" * 40,
            base_ref="main",
            base_sha="b" * 40,
            labels=("tab:ready",),
        )
        second_worktree = PreparedPrWorktree(
            number=13,
            path=self.home / ".local/share/termoose/tab/worktrees/pr-13-cccccccccccc",
            head_sha="c" * 40,
            base_sha="b" * 40,
            head_ref=second.head_ref,
            base_ref="main",
        )
        snapshot = PrQueueSnapshot(
            repository="example-org/example-repo",
            candidates=(self.candidate, second),
            scanned=2,
            truncated=False,
        )
        status, result, manager_type, audit_call, _, publisher_type = self.invoke(
            snapshot=snapshot, max_prs="2", worktrees=[self.worktree, second_worktree],
        )
        self.assertEqual(status, 0)
        self.assertEqual(result["candidate_count"], 2)
        self.assertEqual(manager_type.call_count, 2)
        self.assertEqual(manager_type.call_args_list[0].kwargs["fetch_token"], "secret-token")
        self.assertEqual(manager_type.call_args_list[1].kwargs["fetch_token"], "secret-token")
        self.assertEqual(manager_type.return_value.prepare.call_count, 2)
        self.assertEqual(audit_call.call_count, 2)
        self.assertIsNone(self.client_type.return_value.token)
        self.assertEqual(self.token_reader.call_count, 1)
        publisher_type.assert_not_called()

    def test_check_profile_requires_explicit_execution_flag(self):
        status, result, manager_type, audit_call, devtools_call, publisher_type = self.invoke(
            check_profile="ci-all",
        )
        self.assertEqual(status, 2)
        self.assertEqual(result["status"], "blocked")
        manager_type.return_value.prepare.assert_not_called()
        audit_call.assert_not_called()
        devtools_call.assert_not_called()
        publisher_type.assert_not_called()

    def test_explicit_check_profile_runs_and_publishes_redacted_summary(self):
        status, result, _, _, devtools_call, publisher_type = self.invoke(
            publish=True, check_profile="ci-all", execute_checks=True, execution_gate=True,
        )
        self.assertEqual(status, 0)
        self.assertEqual(result["execution"], "audit-and-fixed-checks")
        self.assertEqual(result["source_code_execution"], "repository validation/tests executed")
        self.assertEqual(result["results"][0]["devtools"]["status"], "passed")
        devtools_call.assert_called_once_with(
            worktree=self.worktree.path,
            expected_head_sha=self.candidate.head_sha,
            profile_id="ci-all",
            timeout_seconds=300,
            execution_authorized=True,
        )
        published_devtools = publisher_type.return_value.publish.call_args.kwargs["devtools_result"]
        self.assertEqual(published_devtools["profile_id"], "ci-all")
        self.assertIn("/private/tab/logs/test.log", json.dumps(published_devtools))

    def test_partial_publication_is_blocked_not_passed(self):
        partial = PrPublishResult(
            status="partial",
            comment_url="https://github.com/example-org/example-repo/pull/12#issuecomment-99",
            ready_label_removed=False,
            error="head changed",
        )
        status, result, _, _, _, _ = self.invoke(publish=True, publication=partial)
        self.assertEqual(status, 1)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["results"][0]["publication"]["status"], "partial")

    def test_audit_findings_are_not_reported_as_passed(self):
        audit = PrAuditResult(
            status="completed", exit_code=1, duration_ms=10,
            output_bytes=50, report={"schema": "TAB-repository-audit-v1", "status": "findings"},
        )
        status, result, _, _, devtools_call, _ = self.invoke(audit=audit)
        self.assertEqual(status, 1)
        self.assertEqual(result["status"], "findings")
        devtools_call.assert_not_called()

    def test_blocked_audit_is_not_published_or_tested(self):
        audit = PrAuditResult(
            status="blocked", exit_code=2, duration_ms=10,
            output_bytes=0, report=None, error="timeout",
        )
        status, result, _, _, devtools_call, publisher_type = self.invoke(
            audit=audit, publish=True, check_profile="ci-all", execute_checks=True, execution_gate=True,
        )
        self.assertEqual(status, 1)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(self.token_reader.call_count, 1)
        devtools_call.assert_not_called()
        publisher_type.return_value.publish.assert_not_called()

    def test_truncated_queue_stops_before_worktree(self):
        snapshot = PrQueueSnapshot(
            repository="example-org/example-repo",
            candidates=(self.candidate,),
            scanned=100,
            truncated=True,
        )
        status, result, manager_type, audit_call, devtools_call, publisher_type = self.invoke(snapshot=snapshot)
        self.assertEqual(status, 2)
        self.assertEqual(result["status"], "blocked")
        manager_type.return_value.prepare.assert_not_called()
        audit_call.assert_not_called()
        devtools_call.assert_not_called()
        publisher_type.assert_not_called()

    def test_candidate_budget_excess_stops_before_worktree(self):
        snapshot = PrQueueSnapshot(
            repository="example-org/example-repo",
            candidates=(self.candidate, self.candidate),
            scanned=2,
            truncated=False,
        )
        status, result, manager_type, audit_call, devtools_call, publisher_type = self.invoke(snapshot=snapshot, max_prs="1")
        self.assertEqual(status, 2)
        self.assertEqual(result["status"], "blocked")
        manager_type.return_value.prepare.assert_not_called()
        audit_call.assert_not_called()
        devtools_call.assert_not_called()
        publisher_type.assert_not_called()

    def test_empty_queue_is_idle(self):
        snapshot = PrQueueSnapshot(
            repository="example-org/example-repo",
            candidates=(),
            scanned=0,
            truncated=False,
        )
        status, result, manager_type, audit_call, devtools_call, publisher_type = self.invoke(snapshot=snapshot)
        self.assertEqual(status, 0)
        self.assertEqual(result["status"], "idle")
        manager_type.assert_not_called()
        audit_call.assert_not_called()
        devtools_call.assert_not_called()
        publisher_type.assert_not_called()


    def test_report_exit_code_mismatch_blocks_checks_and_publication(self):
        mismatched = PrAuditResult(
            status="completed", exit_code=1, duration_ms=10,
            output_bytes=50,
            report={"schema": "TAB-repository-audit-v1", "status": "passed"},
        )
        status, result, _, _, devtools_call, publisher_type = self.invoke(
            audit=mismatched,
            publish=True,
            check_profile="ci-all",
            execute_checks=True,
            execution_gate=True,
        )
        self.assertEqual(status, 1)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["results"][0]["audit"]["exit_code"], 1)
        self.assertEqual(self.token_reader.call_count, 1)
        devtools_call.assert_not_called()
        publisher_type.return_value.publish.assert_not_called()


if __name__ == "__main__":
    unittest.main()
