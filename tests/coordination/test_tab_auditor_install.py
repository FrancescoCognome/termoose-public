from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.tab_auditor_deploy import DeploymentPlanError
from scripts.tab_auditor_install import install_bundle


class AuditorBundleInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.repo = self.base / "repo"
        package = self.repo / "coordination" / "worker"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "readonly_auditor.py").write_text("value = 1\n", encoding="utf-8")
        self.git("init", "-q")
        self.git("config", "user.name", "TAB installer test")
        self.git("config", "user.email", "tab-installer@example.invalid")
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
        self.manifest.write_text(json.dumps({
            "schema": "TAB-auditor-deployment-manifest-v1",
            "version": "test-r3-1",
            "source_commit": self.commit,
            "package_tree_git_sha1": self.tree,
            "hash_algorithm": "git-object-sha1",
            "files": self.files,
            "files_total_bytes": total,
            "preflight": {
                "doctor_profile": "audit-only",
                "self_test_profile": "audit-only",
                "report_persistence": "disabled",
            },
        }), encoding="utf-8")
        self.destination = self.home / ".local" / "opt" / "termoose-auditor" / "test-r3-1"

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        env = dict(os.environ)
        env.update({
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
        })
        return subprocess.run(
            ["git", "-C", str(self.repo), *args],
            env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        )

    def test_installs_exact_pinned_files_privately_without_activation(self):
        head_before = self.git("rev-parse", "HEAD").stdout
        result = install_bundle(self.repo, self.manifest, self.destination, home=self.home)
        self.assertEqual(result["schema"], "TAB-auditor-install-v1")
        self.assertEqual(result["status"], "installed")
        self.assertEqual(result["files"], 2)
        self.assertEqual(result["activation"], "not-performed")
        self.assertEqual(result["goose"], "not-invoked")
        self.assertEqual(self.git("rev-parse", "HEAD").stdout, head_before)
        self.assertEqual(stat_mode(self.destination), 0o700)
        for item in self.files:
            path = self.destination / item["path"]
            self.assertEqual(stat_mode(path), 0o600)
            self.assertEqual(path.read_bytes(), (self.repo / item["path"]).read_bytes())

    def test_direct_cli_help_imports_from_repository_root(self):
        repository = Path(__file__).resolve().parents[2]
        result = subprocess.run(
            [sys.executable, str(repository / "scripts" / "tab_auditor_install.py"), "--help"],
            cwd=repository, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--install", result.stdout)

    def test_non_audit_only_preflight_is_rejected_before_writes(self):
        value = json.loads(self.manifest.read_text(encoding="utf-8"))
        value["preflight"]["doctor_profile"] = "full"
        self.manifest.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaises(DeploymentPlanError):
            install_bundle(self.repo, self.manifest, self.destination, home=self.home)
        self.assertFalse(self.destination.exists())

    def test_existing_destination_is_never_overwritten(self):
        self.destination.mkdir(parents=True)
        sentinel = self.destination / "keep.txt"
        sentinel.write_text("preserve", encoding="utf-8")
        with self.assertRaises(DeploymentPlanError):
            install_bundle(self.repo, self.manifest, self.destination, home=self.home)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")

    def test_destination_outside_home_is_rejected_without_writes(self):
        outside = self.base / "outside" / "test-r3-1"
        with self.assertRaises(DeploymentPlanError):
            install_bundle(self.repo, self.manifest, outside, home=self.home)
        self.assertFalse(outside.exists())

    def test_symlinked_install_parent_is_rejected(self):
        outside = self.base / "outside"
        outside.mkdir()
        linked = self.home / "linked"
        linked.symlink_to(outside, target_is_directory=True)
        destination = linked / "test-r3-1"
        with self.assertRaises(DeploymentPlanError):
            install_bundle(self.repo, self.manifest, destination, home=self.home)
        self.assertFalse((outside / "test-r3-1").exists())


def stat_mode(path: Path) -> int:
    return path.lstat().st_mode & 0o777


if __name__ == "__main__":
    unittest.main()
