from __future__ import annotations

import base64
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from coordination.worker.pr_worktree import PrWorktreeError, PrWorktreeManager, _safe_ref


class PrWorktreeManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.home.chmod(0o700)
        self.seed = self.root / "seed"
        self.seed.mkdir()
        self.remote = self.root / "remote.git"
        self.git(self.seed, "init", "-q", "-b", "main")
        self.git(self.seed, "config", "user.name", "TAB test")
        self.git(self.seed, "config", "user.email", "tab-test@example.invalid")
        (self.seed / "sample.txt").write_text("base\n", encoding="utf-8")
        self.git(self.seed, "add", "sample.txt")
        self.git(self.seed, "commit", "-qm", "base")
        self.base_sha = self.git(self.seed, "rev-parse", "HEAD").stdout.decode().strip()
        self.git(self.seed, "switch", "-qc", "feat/chatgpt/sample")
        (self.seed / "sample.txt").write_text("head\n", encoding="utf-8")
        self.git(self.seed, "commit", "-qam", "head")
        self.head_sha = self.git(self.seed, "rev-parse", "HEAD").stdout.decode().strip()
        self.git(self.root, "init", "--bare", "-q", str(self.remote))
        self.git(self.seed, "remote", "add", "origin", str(self.remote))
        self.git(self.seed, "push", "-q", "origin", "main")
        self.git(self.seed, "push", "-q", "origin", "feat/chatgpt/sample")
        self.git(self.seed, "push", "-q", "origin", "HEAD:refs/pull/12/head")

        self.manager = PrWorktreeManager(
            home=self.home, owner="example-org", repo="termoose",
        )
        self.manager._ensure_layout()
        self.manager.mirror.mkdir(mode=0o700)
        self.manager.mirror.chmod(0o700)
        self.git(self.manager.mirror, "init", "--bare", "-q")
        self.git(self.manager.mirror, "remote", "add", "origin", str(self.remote))
        self.manager._ensure_layout = lambda: None
        self.manager._ensure_mirror = lambda: None
        self.manager._env = lambda: {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "file",
        }

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def git(cwd: Path, *args: str):
        return subprocess.run(
            ["git", "-C", str(cwd), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=True,
        )

    def prepare(self, *, head_sha=None):
        return self.manager.prepare(
            number=12,
            head_ref="feat/chatgpt/sample",
            head_sha=head_sha or self.head_sha,
            base_ref="main",
            base_sha=self.base_sha,
        )

    def test_prepares_detached_private_worktree_at_exact_pr_head(self):
        result = self.prepare()
        self.assertEqual(result.head_sha, self.head_sha)
        self.assertEqual(result.base_sha, self.base_sha)
        self.assertEqual(self.git(result.path, "rev-parse", "HEAD").stdout.decode().strip(),
                         self.head_sha)
        self.assertEqual(self.git(result.path, "status", "--porcelain").stdout, b"")
        self.assertEqual(result.path.stat().st_mode & 0o777, 0o700)
        self.assertEqual((result.path / "sample.txt").read_text(encoding="utf-8"), "head\n")

    def test_rejects_head_sha_mismatch_before_creating_worktree(self):
        with self.assertRaises(PrWorktreeError):
            self.prepare(head_sha="f" * 40)
        self.assertFalse((self.manager.worktrees / f"pr-12-{'f' * 12}").exists())

    def test_reuses_only_the_same_clean_verified_worktree(self):
        first = self.prepare()
        second = self.prepare()
        self.assertEqual(first.path, second.path)
        self.assertEqual(second.head_sha, self.head_sha)

    def test_existing_worktree_with_untracked_file_is_rejected(self):
        first = self.prepare()
        (first.path / "unexpected.txt").write_text("unexpected\\n", encoding="utf-8")
        with self.assertRaises(PrWorktreeError):
            self.prepare()

    def test_rejects_existing_worktree_destination(self):
        destination = self.manager.worktrees / f"pr-12-{self.head_sha[:12]}"
        destination.mkdir(mode=0o700)
        with self.assertRaises(PrWorktreeError):
            self.prepare()

    def test_rejects_unsafe_refs(self):
        for value in ("feat/../../main", "feat//bad", "feat/.hidden", "feat/a.lock", "feat/a@{b}"):
            with self.subTest(value=value):
                self.assertFalse(_safe_ref(value))
        self.assertTrue(_safe_ref("feat/chatgpt/add-feature"))

    def test_pat_is_attached_only_to_git_fetch_environment(self):
        token = "github_pat_" + "Z" * 40
        manager = PrWorktreeManager(
            home=self.home, owner="example-org", repo="termoose", fetch_token=token,
        )
        with patch("coordination.worker.pr_worktree.subprocess.run",
                   return_value=SimpleNamespace(returncode=0, stdout=b"")) as run:
            manager._git("fetch", include_fetch_token=True)
            fetch_args, fetch_kwargs = run.call_args
            self.assertNotIn(token, " ".join(fetch_args[0]))
            self.assertEqual(fetch_kwargs["env"]["GIT_CONFIG_COUNT"], "1")
            header = fetch_kwargs["env"]["GIT_CONFIG_VALUE_0"]
            self.assertTrue(header.startswith("AUTHORIZATION: "))
            scheme, encoded = header.partition(": ")[2].split(" ", 1)
            self.assertEqual(scheme.lower(), "basic")
            self.assertNotIn(token, header)
            decoded = base64.b64decode(encoded, validate=True).decode("ascii")
            self.assertEqual(decoded, f"x-access-token:{token}")
            manager._git("rev-parse", "HEAD")
            _, other_kwargs = run.call_args
            self.assertNotIn("GIT_CONFIG_VALUE_0", other_kwargs["env"])
            self.assertNotIn("GIT_CONFIG_COUNT", other_kwargs["env"])

    def test_rejects_protected_head_branch(self):
        with self.assertRaises(PrWorktreeError):
            self.manager.prepare(
                number=12, head_ref="main", head_sha=self.head_sha,
                base_ref="main", base_sha=self.base_sha,
            )


if __name__ == "__main__":
    unittest.main()
