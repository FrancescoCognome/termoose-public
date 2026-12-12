from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.tab_auditor_deploy import DeploymentPlanError, build_dry_run


class AuditorDeploymentDryRunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.repo = self.base / "repo"
        package = self.repo / "coordination" / "worker"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "readonly_auditor.py").write_text("value = 1\n", encoding="utf-8")
        (package / "excluded_helper.py").write_text("not_installed = True\n", encoding="utf-8")
        self.git("init", "-q")
        self.git("config", "user.name", "TAB bundle test")
        self.git("config", "user.email", "tab-bundle@example.invalid")
        self.git("add", "coordination/worker")
        self.git("commit", "-qm", "bundle fixture")
        self.commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        self.tree = self.git("rev-parse", "HEAD:coordination/worker").stdout.decode().strip()
        self.files = []
        total = 0
        for path in ["coordination/worker/__init__.py", "coordination/worker/readonly_auditor.py"]:
            blob = self.git("rev-parse", "HEAD:" + path).stdout.decode().strip()
            size = (self.repo / path).stat().st_size
            total += size
            self.files.append({"path": path, "git_blob_sha1": blob, "size_bytes": size})
        self.manifest = self.base / "manifest.json"
        self.value = {
            "schema": "TAB-auditor-deployment-manifest-v1",
            "version": "test-r3-1",
            "source_commit": self.commit,
            "package_tree_git_sha1": self.tree,
            "hash_algorithm": "git-object-sha1",
            "files": self.files,
            "files_total_bytes": total,
        }
        self.write_manifest()

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        env = dict(os.environ)
        env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
        return subprocess.run(["git", "-C", str(self.repo), *args], env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True)

    def write_manifest(self):
        self.manifest.write_text(json.dumps(self.value), encoding="utf-8")

    def test_git_environment_disables_network_protocols(self):
        from scripts import tab_auditor_deploy
        env = tab_auditor_deploy._environment("/usr/bin/git")
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "file")

    def test_valid_manifest_produces_exact_nonwriting_plan(self):
        destination = self.base / "versions" / "test-r3-1"
        result = build_dry_run(self.repo, self.manifest, destination)
        self.assertEqual(result["schema"], "TAB-auditor-deployment-dry-run-v1")
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["source_commit"], self.commit)
        self.assertEqual(result["files_total_bytes"], self.value["files_total_bytes"])
        self.assertFalse(result["write_performed"])
        self.assertFalse(destination.exists())


    def test_checked_in_bundle_manifests_match_their_pinned_source_trees(self):
        repository = Path(__file__).resolve().parents[2]
        manifests = [
            repository / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-10.json",
            repository / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-10-r3.3.json",
            repository / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-11-r3.4.json",
            repository / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-11-r3.5.json",
            repository / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-11-r3.5.1.json",
            repository / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-11-r3.5.2.json",
            repository / "deployment" / "TAB_READ_ONLY_AUDITOR_BUNDLE_2026-12-12-r3.5.3.json",
        ]
        for manifest in manifests:
            with self.subTest(manifest=manifest.name):
                value = json.loads(manifest.read_text(encoding="utf-8"))
                destination = self.base / "checked-in-bundle" / value["version"]
                result = build_dry_run(repository, manifest, destination)
                self.assertEqual(result["status"], "passed")
                self.assertEqual(result["source_commit"], value["source_commit"])
                self.assertEqual(len(result["files"]), len(value["files"]))
                self.assertEqual(result["files_total_bytes"], value["files_total_bytes"])
                self.assertFalse(destination.exists())

    def test_unlisted_python_source_is_pinned_but_not_part_of_install_allowlist(self):
        destination = self.base / "versions" / "test-r3-1"
        result = build_dry_run(self.repo, self.manifest, destination)
        self.assertEqual(
            {item["path"] for item in result["files"]},
            {item["path"] for item in self.value["files"]},
        )
        self.assertNotIn(
            "coordination/worker/excluded_helper.py",
            {item["path"] for item in result["files"]},
        )
        self.assertFalse(destination.exists())

    def test_destination_inside_checkout_is_rejected(self):
        with self.assertRaises(DeploymentPlanError):
            build_dry_run(self.repo, self.manifest, self.repo / "versions" / "test-r3-1")

    def test_destination_must_not_overwrite_existing_version(self):
        destination = self.base / "versions" / "test-r3-1"
        destination.mkdir(parents=True)
        with self.assertRaises(DeploymentPlanError):
            build_dry_run(self.repo, self.manifest, destination)

    def test_tampered_blob_pin_is_rejected(self):
        self.value["files"][0]["git_blob_sha1"] = "0" * 40
        self.write_manifest()
        with self.assertRaises(DeploymentPlanError):
            build_dry_run(self.repo, self.manifest, self.base / "versions" / "test-r3-1")


    def test_git_output_limit_is_hard_bounded(self):
        from unittest.mock import patch
        from scripts import tab_auditor_deploy
        fake_git = self.base / "fake-git"
        fake_git.write_text("#!/bin/sh\nprintf 012345678901234567890123456789\n", encoding="utf-8")
        fake_git.chmod(0o700)
        with patch.object(tab_auditor_deploy, "MAX_GIT_OUTPUT", 16):
            with self.assertRaises(DeploymentPlanError):
                tab_auditor_deploy._git(str(fake_git), self.repo, ("status",))

    def test_non_audit_only_preflight_policy_is_rejected(self):
        self.value["preflight"] = {
            "doctor_profile": "full",
            "self_test_profile": "audit-only",
            "report_persistence": "disabled",
        }
        self.write_manifest()
        with self.assertRaises(DeploymentPlanError):
            build_dry_run(self.repo, self.manifest, self.base / "versions" / "test-r3-1")

    def test_path_traversal_in_manifest_is_rejected(self):
        self.value["files"][0]["path"] = "coordination/worker/../../outside.py"
        self.write_manifest()
        with self.assertRaises(DeploymentPlanError):
            build_dry_run(self.repo, self.manifest, self.base / "versions" / "test-r3-1")


if __name__ == "__main__":
    unittest.main()
