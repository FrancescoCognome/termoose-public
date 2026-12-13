from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from coordination.worker.readonly_auditor import AuditError, audit_repository, main
from coordination.worker.static_checks import scan_secret_payloads, triage_high_entropy_payloads


class ReadOnlyAuditorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "repo"
        self.root.mkdir()
        self.env = dict(os.environ)
        self.env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                         "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
        self.git("init", "-q")
        self.git("config", "user.name", "TAB test")
        self.git("config", "user.email", "tab-test@example.invalid")
        (self.root / "valid.py").write_text("value = 1\n", encoding="utf-8")
        (self.root / "valid.json").write_text('{"value": 1}\n', encoding="utf-8")
        self.git("add", "valid.py", "valid.json")
        self.git("commit", "-qm", "fixture")

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], env=self.env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True)

    def test_worker_package_import_has_no_module_side_effects(self):
        repository = Path(__file__).resolve().parents[2]
        probe = (
            "import sys; import coordination.worker; "
            "loaded = sorted(name for name in sys.modules "
            "if name.startswith('coordination.worker.')); "
            "assert not loaded, loaded"
        )
        env = {
            "PATH": os.defpath,
            "PYTHONPATH": str(repository),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "LC_ALL": "C",
        }
        result = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=repository,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_clean_audit_is_json_compatible_and_does_not_mutate_checkout(self):
        head_before = self.git("rev-parse", "HEAD").stdout
        index = self.root / ".git" / "index"
        index_before = hashlib.sha256(index.read_bytes()).hexdigest()
        source_before = hashlib.sha256((self.root / "valid.py").read_bytes()).hexdigest()
        report = audit_repository(self.root)
        self.assertEqual(report["schema"], "TAB-repository-audit-v1")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["execution"], "not-performed")
        self.assertEqual(report["goose"], "not-invoked")
        json.dumps(report)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout, head_before)
        self.assertEqual(hashlib.sha256(index.read_bytes()).hexdigest(), index_before)
        self.assertEqual(hashlib.sha256((self.root / "valid.py").read_bytes()).hexdigest(), source_before)
        self.assertEqual(self.git("status", "--porcelain").stdout, b"")

    def test_secret_finding_redacts_value(self):
        secret = "ghp_" + "A" * 30
        (self.root / "credential.txt").write_text(secret + "\n", encoding="ascii")
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "findings")
        rendered = json.dumps(report)
        self.assertNotIn(secret, rendered)
        self.assertTrue(any(item.get("rule_id") == "github-token" for item in report["findings"]))



    def test_cli_secret_triage_emits_only_redacted_metadata(self):
        candidate = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG"
        (self.root / "settings.py").write_text(
            f'API_TOKEN = "{candidate}"\n', encoding="ascii"
        )
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(["--triage-secrets", str(self.root)])
        report = json.loads(output.getvalue())
        self.assertEqual(exit_code, 1)
        self.assertEqual(report["secret_triage"]["candidate_count"], 1)
        self.assertFalse(report["secret_triage"]["values_included"])
        self.assertEqual(report["secret_triage"]["candidates"][0]["classification"],
                         "credential-context")
        self.assertNotIn(candidate, output.getvalue())
        self.assertEqual(report["execution"], "not-performed")
        self.assertEqual(report["goose"], "not-invoked")
        self.assertEqual(report["network"], "not-used")
        self.assertEqual(report["repository_mutations"], "none")

    def test_incomplete_pem_header_is_not_classified_as_a_private_key(self):
        pem_header = "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5
        (self.root / "marker.txt").write_text(pem_header + "\n", encoding="ascii")
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "passed")
        self.assertFalse(any(item.get("rule_id") == "private-key" for item in report["findings"]))

    def test_sensitive_paths_are_reported_without_reading_values(self):
        secret_value = "do-not-print-this"
        (self.root / ".env").write_text("API_KEY=" + secret_value + "\n", encoding="utf-8")
        (self.root / ".env.example").write_text("API_KEY=placeholder\n", encoding="utf-8")
        from unittest.mock import patch
        from coordination.worker import readonly_auditor
        original_read = readonly_auditor._read_file_at
        def guarded_read(directory_fd, name, before):
            if name == ".env":
                raise AssertionError("sensitive file contents must not be read")
            return original_read(directory_fd, name, before)
        with patch.object(readonly_auditor, "_read_file_at", side_effect=guarded_read):
            report = audit_repository(self.root)
        self.assertEqual(report["status"], "blocked")
        rendered = json.dumps(report)
        self.assertNotIn(secret_value, rendered)
        self.assertTrue(any(item.get("rule_id") == "credential-shaped-path"
                            and item.get("path") == ".env" for item in report["findings"]))
        self.assertFalse(any(item.get("rule_id") == "credential-shaped-path"
                             and item.get("path") == ".env.example" for item in report["findings"]))


    def test_credential_directories_are_reported_without_traversal(self):
        credential_dir = self.root / ".ssh"
        credential_dir.mkdir()
        (credential_dir / "id_ed25519").write_text("private material", encoding="utf-8")
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "findings")
        self.assertTrue(any(item.get("rule_id") == "credential-shaped-directory"
                            and item.get("path") == ".ssh" for item in report["findings"]))
        self.assertFalse(any(item.get("path") == ".ssh/id_ed25519" for item in report["findings"]))

    def test_v1m_entropy_finding_is_redacted(self):
        candidate = "Ab3xQ9mL2pR7vT5nK8cW4yF6hJ1sD0gB"
        (self.root / "opaque-token.txt").write_text(candidate + "\n", encoding="ascii")
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "findings")
        rendered = json.dumps(report)
        self.assertNotIn(candidate, rendered)
        self.assertTrue(any(item.get("rule_id") == "high-entropy-token"
                            for item in report["findings"]))

    def test_invalid_python_is_reported_without_execution(self):
        (self.root / "broken.py").write_text("if True print('no')\n", encoding="utf-8")
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "findings")
        self.assertTrue(any(item.get("rule_id") == "invalid-source" for item in report["findings"]))

    def test_symlink_is_reported_and_target_is_not_read(self):
        target = Path(self.temp.name) / "outside.txt"
        target.write_text("outside\n", encoding="utf-8")
        (self.root / "linked.txt").symlink_to(target)
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "findings")
        self.assertTrue(any(item.get("rule_id") == "symlink" for item in report["findings"]))
        self.assertEqual(target.read_text(encoding="utf-8"), "outside\n")


    def test_git_configured_external_helpers_are_not_executed(self):
        marker = Path(self.temp.name) / "helper-ran"
        helper = Path(self.temp.name) / "hostile-helper.sh"
        helper.write_text("#!/bin/sh\nprintf ran > " + str(marker) + "\n", encoding="utf-8")
        helper.chmod(0o700)
        self.git("config", "core.fsmonitor", str(helper))
        self.git("config", "diff.external", str(helper))
        (self.root / "valid.py").write_text("value = 2\n", encoding="utf-8")
        audit_repository(self.root)
        self.assertFalse(marker.exists())

    def test_diff_check_reports_whitespace_finding(self):
        (self.root / "valid.py").write_text("value = 2  \n", encoding="utf-8")
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "findings")
        self.assertTrue(any(item["check_id"] == "git-diff-check" and item["status"] == "failed"
                            for item in report["checks"]))

    def test_git_output_limit_is_enforced(self):
        from unittest.mock import patch
        from coordination.worker import readonly_auditor
        fake_git = Path(self.temp.name) / "fake-git"
        fake_git.write_text("#!/bin/sh\nprintf 012345678901234567890123456789\n\n", encoding="utf-8")
        fake_git.chmod(0o700)
        with patch.object(readonly_auditor, "MAX_GIT_OUTPUT", 16):
            with self.assertRaises(AuditError):
                readonly_auditor._run_git(str(fake_git), self.root, ("status",))

    def test_git_timeout_is_enforced_and_process_group_is_stopped(self):
        from coordination.worker import readonly_auditor
        fake_git = Path(self.temp.name) / "slow-git"
        fake_git.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
        fake_git.chmod(0o700)
        started = __import__("time").monotonic()
        with self.assertRaises(AuditError):
            readonly_auditor._run_git(str(fake_git), self.root, ("status",), timeout=0.1)
        self.assertLess(__import__("time").monotonic() - started, 2.0)

    def test_missing_git_is_blocked(self):
        from unittest.mock import patch
        from coordination.worker import readonly_auditor
        with patch.object(readonly_auditor.shutil, "which", return_value=None):
            with self.assertRaises(AuditError):
                audit_repository(self.root)


    def test_binary_file_blocks_secret_scan_without_corrupting_inventory_count(self):
        (self.root / "binary.dat").write_bytes(bytes([0, 255]) + b"binary")
        report = audit_repository(self.root)
        self.assertEqual(report["status"], "blocked")
        inventory_check = next(item for item in report["checks"] if item["check_id"] == "inventory")
        secret_check = next(item for item in report["checks"] if item["check_id"] == "secret-scan")
        self.assertEqual(inventory_check["status"], "passed")
        self.assertEqual(report["inventory"]["skipped"], 0)
        self.assertEqual(secret_check["status"], "blocked")
        self.assertEqual(report["secret_scan"]["scanned_files"], 2)
        self.assertEqual(report["secret_scan"]["skipped_binary_files"], 1)
        self.assertTrue(any(item.get("check_id") == "secret-scan"
                            and item.get("rule_id") == "binary-file-not-secret-scanned"
                            for item in report["findings"]))


    def test_bounded_gzip_text_payload_is_secret_scanned_in_memory(self):
        secret = "ghp_" + "A" * 30
        payload = f'API_TOKEN = "{secret}"\n'.encode("ascii")
        (self.root / "archived-source.py.gz").write_bytes(gzip.compress(payload))
        report = audit_repository(self.root)
        secret_check = next(item for item in report["checks"] if item["check_id"] == "secret-scan")
        self.assertEqual(secret_check["status"], "failed")
        self.assertEqual(report["secret_scan"]["scanned_files"], 3)
        self.assertEqual(report["secret_scan"]["skipped_binary_files"], 0)
        self.assertEqual(report["secret_scan"]["compressed_files_scanned"], 1)
        self.assertTrue(any(item.get("rule_id") == "github-token"
                            and item.get("path") == "archived-source.py.gz"
                            for item in report["findings"]))
        self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(report["execution"], "not-performed")
        self.assertEqual(report["goose"], "not-invoked")

    def test_gzip_decompression_rejects_oversize_and_invalid_payloads(self):
        from coordination.worker.readonly_auditor import MAX_FILE_BYTES, _bounded_gzip_payload
        oversized = gzip.compress(b"x" * (MAX_FILE_BYTES + 1))
        self.assertIsNone(_bounded_gzip_payload(oversized))
        self.assertIsNone(_bounded_gzip_payload(b"\x1f\x8bnot-a-valid-gzip-stream"))

    def test_gzip_aggregate_decompression_respects_scanner_input_cap(self):
        from coordination.worker.readonly_auditor import (
            MAX_FILE_BYTES, MAX_SOURCE_BYTES, _secret_scan_inputs,
        )
        payload = gzip.compress(b"x" * MAX_FILE_BYTES)
        count = MAX_SOURCE_BYTES // MAX_FILE_BYTES + 1
        files = [(f"archive-{index}.txt.gz", payload) for index in range(count)]
        scanned, skipped, compressed = _secret_scan_inputs(files)
        self.assertEqual(len(scanned), count - 1)
        self.assertEqual(len(skipped), 1)
        self.assertEqual(len(compressed), count - 1)
        self.assertEqual(sum(len(data) for _, data in scanned), MAX_SOURCE_BYTES)

    def test_file_replacement_or_same_size_mutation_is_detected(self):
        from coordination.worker import readonly_auditor
        target = self.root / "valid.py"
        before = target.stat()
        target.write_text("value = 2\n", encoding="utf-8")
        directory_fd = os.open(self.root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            with self.assertRaises(AuditError):
                readonly_auditor._read_file_at(directory_fd, "valid.py", before)
        finally:
            os.close(directory_fd)

    def test_relative_root_is_blocked(self):
        with self.assertRaises(AuditError):
            audit_repository("relative/path")


    def test_doctor_reports_required_capabilities(self):
        from coordination.worker.readonly_auditor import doctor_report
        report = doctor_report()
        self.assertEqual(report["schema"], "TAB-auditor-doctor-v1")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["execution"], "not-performed")
        self.assertEqual(report["network"], "not-used")
        check_ids = {item["check_id"] for item in report["checks"]}
        self.assertIn("fs-dir_fd_mkdir", check_ids)
        self.assertIn("fs-dir_fd_link", check_ids)
        self.assertIn("fs-dir_fd_unlink", check_ids)
        self.assertIn("fs-fsync", check_ids)

    def test_doctor_blocks_cleanly_when_hard_link_is_unavailable(self):
        from coordination.worker.readonly_auditor import doctor_report
        with patch("coordination.worker.readonly_auditor.os.link", None):
            report = doctor_report()
        self.assertEqual(report["status"], "blocked")
        link_check = next(item for item in report["checks"] if item["check_id"] == "fs-dir_fd_link")
        self.assertEqual(link_check["status"], "blocked")

    def test_doctor_cli_returns_blocked_exit_code_without_hard_link(self):
        output = io.StringIO()
        with patch("coordination.worker.readonly_auditor.os.link", None), redirect_stdout(output):
            code = main(["--doctor"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())["status"], "blocked")

    def test_audit_only_doctor_ignores_optional_report_store_hardlink(self):
        from coordination.worker.readonly_auditor import doctor_report
        with patch("coordination.worker.readonly_auditor.os.link", None):
            report = doctor_report(profile="audit-only")
        self.assertEqual(report["profile"], "audit-only")
        self.assertEqual(report["status"], "passed")
        check_ids = {item["check_id"] for item in report["checks"]}
        self.assertNotIn("fs-dir_fd_link", check_ids)
        self.assertIn("fs-dir_fd_open", check_ids)
        self.assertIn("fs-scandir_fd", check_ids)

    def test_audit_only_doctor_cli_passes_without_report_store_hardlink(self):
        output = io.StringIO()
        with patch("coordination.worker.readonly_auditor.os.link", None), redirect_stdout(output):
            code = main(["--doctor", "--profile", "audit-only"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(report["profile"], "audit-only")
        self.assertEqual(report["status"], "passed")

    def test_audit_only_self_test_skips_report_store_entirely(self):
        from coordination.worker.readonly_auditor import self_test_report
        with patch("coordination.worker.audit_report_store.save_report",
                   side_effect=AssertionError("report store must not be called")):
            report = self_test_report(profile="audit-only")
        self.assertEqual(report["profile"], "audit-only")
        self.assertEqual(report["status"], "passed")
        self.assertIn("head-index-source-unchanged", report["checks"])
        self.assertNotIn("private-report-store-roundtrip", report["checks"])

    def test_synthetic_self_test_uses_only_temporary_repository(self):
        from coordination.worker.readonly_auditor import self_test_report
        report = self_test_report()
        self.assertEqual(report["schema"], "TAB-auditor-self-test-v1")
        self.assertEqual(report["status"], "passed")
        self.assertIn("head-index-source-unchanged", report["checks"])
        self.assertIn("private-report-store-roundtrip", report["checks"])
        self.assertIn("private-report-store-explicit-delete", report["checks"])
        self.assertEqual(report["goose"], "not-invoked")
        self.assertEqual(report["network"], "not-used")

    def test_cli_returns_stable_blocked_exit_code(self):
        self.assertEqual(main(["--repo", str(self.root / "missing")]), 2)


    def test_cli_persistence_is_opt_in_and_explicit(self):
        from unittest.mock import patch
        home = Path(self.temp.name) / "private-home"
        home.mkdir(mode=0o700)
        home.chmod(0o700)
        default_output = io.StringIO()
        with patch("coordination.worker.audit_report_store.Path.home", return_value=home):
            with redirect_stdout(default_output):
                default_exit = main(["--repo", str(self.root)])
        self.assertEqual(default_exit, 0)
        self.assertFalse((home / ".termoose").exists())

        persisted_output = io.StringIO()
        with patch("coordination.worker.audit_report_store.Path.home", return_value=home):
            with redirect_stdout(persisted_output):
                persisted_exit = main(["--repo", str(self.root), "--persist-report"])
        persisted = json.loads(persisted_output.getvalue())
        self.assertEqual(persisted_exit, 0)
        self.assertEqual(persisted["report_storage"]["status"], "stored")
        self.assertTrue(Path(persisted["report_storage"]["path"]).is_file())
        self.assertEqual(persisted["execution"], "not-performed")
        self.assertEqual(persisted["goose"], "not-invoked")
        self.assertEqual(persisted["network"], "not-used")
        self.assertEqual(persisted["repository_mutations"], "none")


    def test_entropy_scanner_classifies_structural_references_without_allowlisting(self):
        token = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG"
        branch_token = "feature/aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG"
        fixture_token = "Z8yX6wV4uT2sR0qP9nM7kJ5hG3fD1cB8aE6iL4oQ2pW"
        files = [
            ("README.md", f'source_url = "https://github.com/acme/repo/tree/{token}"\n'.encode("ascii")),
            ("workflow.yml", f"on:\n  push:\n    branches:\n      - {branch_token}\n".encode("ascii")),
            ("tests/coordination/test_fixture.py",
             f'expected_ref = "{fixture_token}"\n'.encode("ascii")),
        ]
        candidates = [
            item for path_name, payload in files
            for item in triage_high_entropy_payloads([(path_name, payload)])
        ]
        self.assertEqual(
            [item.classification for item in candidates],
            ["repository-reference", "git-reference", "synthetic-fixture"],
        )
        self.assertEqual(scan_secret_payloads(files), ())

    def test_entropy_scanner_keeps_credential_and_ambiguous_candidates(self):
        token = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG"
        files = [
            ("settings.py", f'API_KEY = "{token}"\n'.encode("ascii")),
            ("README.md", f'value = "{token}"\n'.encode("ascii")),
        ]
        findings = scan_secret_payloads(files)
        self.assertEqual(
            {(item.path, item.rule_id) for item in findings},
            {
                ("settings.py", "credential-assignment"),
                ("settings.py", "high-entropy-token"),
                ("README.md", "high-entropy-token"),
            },
        )
        classifications = [
            item.classification for path_name, payload in files
            for item in triage_high_entropy_payloads([(path_name, payload)])
        ]
        self.assertEqual(classifications, ["credential-context", "ambiguous-context"])

    def test_utf8_prefix_keeps_candidate_field_offsets_aligned(self):
        token = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG"
        payload = f'descrizione = "caffè"; value = "{token}"\n'.encode("utf-8")
        candidate = triage_high_entropy_payloads([("README.md", payload)])[0]
        self.assertEqual(candidate.classification, "ambiguous-context")
        self.assertEqual(
            scan_secret_payloads([("README.md", payload)])[0].rule_id,
            "high-entropy-token",
        )

    def test_unrelated_same_line_reference_field_does_not_hide_candidate(self):
        token = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG"
        payload = f'source_ref = "docs/reference.md"; value = "{token}"\n'.encode("ascii")
        candidate = triage_high_entropy_payloads([("README.md", payload)])[0]
        self.assertEqual(candidate.classification, "ambiguous-context")
        self.assertEqual(
            scan_secret_payloads([("README.md", payload)])[0].rule_id,
            "high-entropy-token",
        )

    def test_neighbouring_credential_text_does_not_taint_unrelated_candidate(self):
        token = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG"
        payload = f'# API_TOKEN is configured outside this example\nvalue = "{token}"\n'.encode("ascii")
        candidate = triage_high_entropy_payloads([("README.md", payload)])[0]
        self.assertEqual(candidate.classification, "ambiguous-context")
        self.assertFalse(candidate.credential_context)
        self.assertEqual(
            scan_secret_payloads([("README.md", payload)])[0].rule_id,
            "high-entropy-token",
        )


if __name__ == "__main__":
    unittest.main()
