from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import py_compile
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from coordination.worker.pr_audit import (PrAuditError, run_trusted_auditor_preflight,
                                            run_trusted_readonly_audit)


class PrAuditRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()
        self.home.chmod(0o700)

        self.trusted = self.home / ".local" / "opt" / "termoose-auditor" / "test-version"
        worker = self.trusted / "coordination" / "worker"
        worker.mkdir(parents=True, mode=0o700)
        self._private_dirs(self.home, self.trusted)

        (self.trusted / "coordination" / "__init__.py").write_text("", encoding="utf-8")
        (worker / "__init__.py").write_text("", encoding="utf-8")
        self.module = worker / "readonly_auditor.py"
        self._write_module(
            "import json\n"
            "print(json.dumps({'schema':'TAB-repository-audit-v1','status':'findings','source':'trusted'}))\n"
            "raise SystemExit(1)\n"
        )

        self.worktree = self.home / ".local" / "share" / "termoose" / "tab" / "worktrees" / "pr-1-aaaaaaaaaaaa"
        self.worktree.mkdir(parents=True, mode=0o700)
        self._private_dirs(self.home, self.worktree)
        untrusted_worker = self.worktree / "coordination" / "worker"
        untrusted_worker.mkdir(parents=True, mode=0o700)
        (untrusted_worker / "readonly_auditor.py").write_text(
            "print('UNTRUSTED CODE EXECUTED')\n", encoding="utf-8"
        )
        self._private_files(self.worktree)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _private_dirs(home: Path, target: Path):
        current = home
        for part in target.relative_to(home).parts:
            current = current / part
            if current.exists():
                current.chmod(0o700)

    @staticmethod
    def _private_files(root: Path):
        for path in root.rglob("*"):
            if path.is_file() and not path.is_symlink():
                path.chmod(0o600)
            elif path.is_dir() and not path.is_symlink():
                path.chmod(0o700)

    def _write_module(self, source: str):
        self.module.write_text(source, encoding="utf-8")
        self.module.chmod(0o600)
        self._private_files(self.trusted)

    def run_audit(self, **kwargs):
        env_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.home)
        try:
            return run_trusted_readonly_audit(
                worktree=self.worktree,
                trusted_auditor_root=self.trusted,
                **kwargs,
            )
        finally:
            if env_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = env_home

    def test_runs_installed_trusted_auditor_not_pr_module(self):
        result = self.run_audit()
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.report["status"], "findings")
        self.assertEqual(result.report["source"], "trusted")

    def test_supports_namespace_coordination_package_like_installed_bundle(self):
        (self.trusted / "coordination" / "__init__.py").unlink()
        result = self.run_audit()
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.report["source"], "trusted")

    def test_ignores_preexisting_bytecode_cache_and_executes_checked_source(self):
        trusted_source = self.module.read_text(encoding="utf-8")
        cached_source = trusted_source.replace("'trusted'", "'cached '")
        self.assertEqual(len(cached_source), len(trusted_source))

        self.module.write_text(cached_source, encoding="utf-8")
        self.module.chmod(0o600)
        coordination_cache = self.trusted / "coordination" / "__pycache__"
        coordination_cache.mkdir(mode=0o700)
        cache_path = Path(importlib.util.cache_from_source(str(self.module)))
        py_compile.compile(str(self.module), cfile=str(cache_path), doraise=True)
        source_stat = self.module.stat()

        self.module.write_text(trusted_source, encoding="utf-8")
        self.module.chmod(0o600)
        os.utime(self.module, ns=(source_stat.st_atime_ns, source_stat.st_mtime_ns))
        self._private_files(self.trusted)

        result = self.run_audit()
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.report["source"], "trusted")

    def test_preflight_runs_doctor_and_self_test_with_audit_only_profile(self):
        self._write_module(
            "import json,sys\n"
            "args=sys.argv[1:]\n"
            "if args == ['--doctor','--profile','audit-only']:\n"
            " report={'schema':'TAB-auditor-doctor-v1','profile':'audit-only','status':'passed'}\n"
            "elif args == ['--self-test','--profile','audit-only']:\n"
            " report={'schema':'TAB-auditor-self-test-v1','profile':'audit-only','status':'passed'}\n"
            "else:\n raise SystemExit(9)\n"
            "print(json.dumps(report))\n"
        )
        env_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.home)
        try:
            result = run_trusted_auditor_preflight(trusted_auditor_root=self.trusted)
        finally:
            if env_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = env_home
        self.assertEqual(result.status, "passed")
        self.assertEqual(result.doctor.report["profile"], "audit-only")
        self.assertEqual(result.self_test.report["profile"], "audit-only")

    def test_preflight_stops_when_audit_only_doctor_is_blocked(self):
        self._write_module(
            "import json,sys\n"
            "if sys.argv[1:] == ['--doctor','--profile','audit-only']:\n"
            " print(json.dumps({'schema':'TAB-auditor-doctor-v1','profile':'audit-only','status':'blocked'}))\n"
            " raise SystemExit(2)\n"
            "raise SystemExit(9)\n"
        )
        env_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.home)
        try:
            result = run_trusted_auditor_preflight(trusted_auditor_root=self.trusted)
        finally:
            if env_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = env_home
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.doctor.report["status"], "blocked")
        self.assertEqual(result.self_test.status, "not-run")

    def test_rejects_trusted_auditor_outside_fixed_home_location(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir(mode=0o700)
        with self.assertRaises(PrAuditError):
            run_trusted_readonly_audit(
                worktree=self.worktree,
                trusted_auditor_root=outside,
            )

    def test_timeout_is_blocked_and_process_group_is_terminated(self):
        self._write_module(
            "import time\n"
            "time.sleep(5)\n"
            "print(json.dumps({'schema':'TAB-repository-audit-v1','status':'passed'}))\n"
        )
        result = self.run_audit(timeout_seconds=1)
        self.assertEqual(result.status, "blocked")
        self.assertIn("timed out", result.error)

    def test_output_limit_is_blocked(self):
        self._write_module("print('x' * 10000)\n")
        result = self.run_audit(max_output_bytes=1024)
        self.assertEqual(result.status, "blocked")
        self.assertIn("output exceeded", result.error)

    def test_rejects_symlink_in_trusted_package(self):
        self.module.unlink()
        external = Path(self.temp.name) / "external.py"
        external.write_text("pass\n", encoding="utf-8")
        external.chmod(0o600)
        self.module.symlink_to(external)
        with self.assertRaises(PrAuditError):
            self.run_audit()


    def test_exit_code_must_match_report_status_for_every_operation(self):
        cases = (
            ("audit", "passed", 1, "TAB-repository-audit-v1"),
            ("audit", "findings", 0, "TAB-repository-audit-v1"),
            ("audit", "blocked", 1, "TAB-repository-audit-v1"),
            ("doctor", "passed", 2, "TAB-auditor-doctor-v1"),
            ("doctor", "findings", 0, "TAB-auditor-doctor-v1"),
            ("self-test", "passed", 2, "TAB-auditor-self-test-v1"),
            ("self-test", "blocked", 0, "TAB-auditor-self-test-v1"),
        )
        for operation, report_status, exit_code, schema in cases:
            with self.subTest(operation=operation, status=report_status, exit_code=exit_code):
                self._write_module(
                    "import json,sys\n"
                    "args=sys.argv[1:]\n"
                    f"report={{'schema':'{schema}','status':'{report_status}'}}\n"
                    "if args and args[0] != '--repo':\n"
                    " report['profile']='audit-only'\n"
                    "print(json.dumps(report))\n"
                    f"raise SystemExit({exit_code})\n"
                )
                with patch.dict(os.environ, {"HOME": str(self.home)}):
                    result = run_trusted_readonly_audit(
                        worktree=self.worktree if operation == "audit" else None,
                        trusted_auditor_root=self.trusted,
                        operation=operation,
                    )
                self.assertEqual(result.status, "blocked")
                self.assertEqual(result.exit_code, exit_code)
                self.assertIsNone(result.report)
                self.assertIn("exit code does not match", result.error)


    def test_committed_pr_whitespace_check_uses_verified_base_sha(self):
        def git(*args):
            return subprocess.run(
                ["git", "-C", str(self.worktree), *args],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, check=True,
            )

        git("init", "-q")
        git("config", "user.name", "TAB synthetic test")
        git("config", "user.email", "tab-test@example.invalid")
        source = self.worktree / "committed.py"
        source.write_text("value = 1\n", encoding="utf-8")
        git("add", "committed.py")
        git("commit", "-qm", "base")
        base_sha = git("rev-parse", "HEAD").stdout.decode().strip()
        source.write_text("value = 1  \n", encoding="utf-8")
        git("add", "committed.py")
        git("commit", "-qm", "introduce trailing whitespace")

        self._write_module(
            "import json\n"
            "print(json.dumps({'schema':'TAB-repository-audit-v1','status':'passed',"
            "'repository':{'head':'synthetic-head'},'checks':[],'findings':[]}))\n"
        )
        with patch.dict(os.environ, {"HOME": str(self.home)}):
            result = run_trusted_readonly_audit(
                worktree=self.worktree,
                trusted_auditor_root=self.trusted,
                base_sha=base_sha,
                timeout_seconds=10,
            )
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.report["status"], "findings")
        check = next(item for item in result.report["checks"]
                     if item["check_id"] == "pr-diff-check")
        self.assertEqual(check["status"], "failed")
        self.assertEqual(result.report["pr_diff"]["base_sha"], base_sha)


if __name__ == "__main__":
    unittest.main()
