from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from coordination.worker.pr_queue import (
    GitHubPrQueueClient,
    PrQueueError,
    TokenFileError,
    parse_ready_pull_requests,
    read_dedicated_token,
)


TOKEN = "github_pat_" + "A" * 40
BASE_SHA = "1" * 40
HEAD_SHA = "2" * 40


def make_pr(*, number=12, labels=None, draft=True, state="open",
            base_ref="main", head_ref="feat/chatgpt/add-feature",
            base_repo="example-org/example-repo",
            head_repo="example-org/example-repo",
            base_sha=BASE_SHA, head_sha=HEAD_SHA):
    return {
        "number": number,
        "title": "Add feature",
        "state": state,
        "draft": draft,
        "html_url": f"https://github.com/example-org/example-repo/pull/{number}",
        "labels": [{"name": name} for name in (labels or ["tab:ready"])],
        "base": {
            "ref": base_ref,
            "sha": base_sha,
            "repo": {"full_name": base_repo},
        },
        "head": {
            "ref": head_ref,
            "sha": head_sha,
            "repo": {"full_name": head_repo},
        },
    }


def make_graphql_node(*, number=12, labels=None, draft=True, state="OPEN",
                      base_ref="main", head_ref="feat/chatgpt/add-feature",
                      base_repo="example-org/example-repo",
                      head_repo="example-org/example-repo",
                      base_sha=BASE_SHA, head_sha=HEAD_SHA):
    item = make_pr(
        number=number, labels=labels, draft=draft, state="open",
        base_ref=base_ref, head_ref=head_ref, base_repo=base_repo,
        head_repo=head_repo, base_sha=base_sha, head_sha=head_sha,
    )
    return {
        "number": item["number"],
        "title": item["title"],
        "url": item["html_url"],
        "state": state,
        "isDraft": draft,
        "labels": {
            "nodes": item["labels"],
            "pageInfo": {"hasNextPage": False},
        },
        "baseRefName": base_ref,
        "baseRefOid": base_sha,
        "headRefName": head_ref,
        "headRefOid": head_sha,
        "baseRepository": {"nameWithOwner": base_repo},
        "headRepository": {"nameWithOwner": head_repo},
    }


def make_graphql_response(nodes=None, *, has_next=False):
    return json.dumps({
        "data": {
            "search": {
                "nodes": list(nodes if nodes is not None else [make_graphql_node()]),
                "pageInfo": {"hasNextPage": has_next},
            }
        }
    }).encode("utf-8")


class TokenFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name) / "home"
        self.config = self.home / ".config" / "termoose"
        self.config.mkdir(parents=True)
        self.home.chmod(0o700)
        (self.home / ".config").chmod(0o700)
        self.config.chmod(0o700)
        self.token_path = self.config / "github-pr-verifier.token"
        self.token_path.write_text(TOKEN + "\n", encoding="ascii")
        self.token_path.chmod(0o600)

    def tearDown(self):
        self.temp.cleanup()

    def test_reads_fine_grained_pat_from_private_file(self):
        self.assertEqual(read_dedicated_token(self.token_path, home=self.home), TOKEN)

    def test_rejects_token_outside_home(self):
        outside = Path(self.temp.name) / "outside.token"
        outside.write_text(TOKEN, encoding="ascii")
        outside.chmod(0o600)
        with self.assertRaises(TokenFileError):
            read_dedicated_token(outside, home=self.home)

    def test_rejects_multiple_trailing_newlines(self):
        self.token_path.write_text(TOKEN + "\\n\\n", encoding="ascii")
        self.token_path.chmod(0o600)
        with self.assertRaises(TokenFileError):
            read_dedicated_token(self.token_path, home=self.home)

    def test_rejects_group_or_world_permissions(self):
        self.token_path.chmod(0o640)
        with self.assertRaises(TokenFileError):
            read_dedicated_token(self.token_path, home=self.home)

    def test_rejects_symlink_token_file(self):
        linked = self.config / "linked.token"
        linked.symlink_to(self.token_path)
        with self.assertRaises(TokenFileError):
            read_dedicated_token(linked, home=self.home)

    @unittest.skipUnless(hasattr(os, "link"), "hard-link creation is unavailable on this platform")
    def test_rejects_hardlinked_token_file(self):
        linked = self.config / "second.token"
        os.link(self.token_path, linked)
        with self.assertRaises(TokenFileError):
            read_dedicated_token(self.token_path, home=self.home)


class PullRequestParsingTests(unittest.TestCase):
    def test_accepts_only_open_draft_ready_same_repository_pr(self):
        payload = [
            make_pr(number=12),
            make_pr(number=13, labels=["bug"]),
            make_pr(number=14, draft=False),
            make_pr(number=15, state="closed"),
        ]
        result = parse_ready_pull_requests(payload, owner="example-org", repo="termoose")
        self.assertEqual([item.number for item in result], [12])
        self.assertEqual(result[0].head_sha, HEAD_SHA)
        self.assertEqual(result[0].base_ref, "main")

    def test_rejects_fork_based_ready_pr(self):
        with self.assertRaises(PrQueueError):
            parse_ready_pull_requests(
                [make_pr(head_repo="attacker/termoose")],
                owner="example-org", repo="termoose",
            )

    def test_rejects_unallowlisted_base(self):
        with self.assertRaises(PrQueueError):
            parse_ready_pull_requests(
                [make_pr(base_ref="release")],
                owner="example-org", repo="termoose",
            )

    def test_rejects_unallowlisted_head_prefix(self):
        with self.assertRaises(PrQueueError):
            parse_ready_pull_requests(
                [make_pr(head_ref="main")],
                owner="example-org", repo="termoose",
            )

    def test_rejects_traversal_in_head_branch(self):
        with self.assertRaises(PrQueueError):
            parse_ready_pull_requests(
                [make_pr(head_ref="feat/../../main")],
                owner="example-org", repo="termoose",
            )

    def test_rejects_invalid_head_sha(self):
        with self.assertRaises(PrQueueError):
            parse_ready_pull_requests(
                [make_pr(head_sha="not-a-sha")],
                owner="example-org", repo="termoose",
            )

    def test_rejects_mismatched_pr_url(self):
        item = make_pr()
        item["html_url"] = "https://github.com/attacker/termoose/pull/12"
        with self.assertRaises(PrQueueError):
            parse_ready_pull_requests(
                [item], owner="example-org", repo="termoose",
            )

    def test_rejects_oversized_page(self):
        with self.assertRaises(PrQueueError):
            parse_ready_pull_requests(
                [make_pr(number=index + 1) for index in range(101)],
                owner="example-org", repo="termoose",
            )


class FakeResponse:
    def __init__(self, body, headers=None):
        self.body = body
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        return self.body[:size]


class FakeOpener:
    def __init__(self, response):
        self.response = response
        self.request = None
        self.timeout = None

    def open(self, request, timeout):
        self.request = request
        self.timeout = timeout
        return self.response


class GitHubClientTests(unittest.TestCase):
    def make_client(self, response):
        opener = FakeOpener(response)
        client = GitHubPrQueueClient(
            owner="example-org", repo="termoose", token=TOKEN, opener=opener,
        )
        return client, opener

    def test_uses_minimal_read_only_graphql_request_and_reports_candidates(self):
        client, opener = self.make_client(FakeResponse(make_graphql_response()))
        result = client.list_ready()
        self.assertEqual(result.repository, "example-org/example-repo")
        self.assertEqual([item.number for item in result.candidates], [12])
        self.assertEqual(result.candidates[0].head_sha, HEAD_SHA)
        self.assertEqual(result.candidates[0].base_ref, "main")
        self.assertFalse(result.truncated)
        self.assertEqual(opener.timeout, 10)
        self.assertEqual(opener.request.get_method(), "POST")
        self.assertEqual(opener.request.full_url, "https://api.github.com/graphql")
        self.assertEqual(opener.request.get_header("Authorization"), f"Bearer {TOKEN}")
        request_body = json.loads(opener.request.data.decode("utf-8"))
        self.assertIn("search(query: $query, type: ISSUE, first: 4)", request_body["query"])
        self.assertIn("labels(first: 20)", request_body["query"])
        self.assertIn("repo:example-org/example-repo is:pr is:open draft:true label:tab:ready", request_body["variables"]["query"])
        self.assertNotIn("body", request_body["query"].lower())

    def test_marks_graphql_page_truncated_when_more_prs_exist(self):
        client, _ = self.make_client(FakeResponse(make_graphql_response(has_next=True)))
        self.assertTrue(client.list_ready().truncated)

    def test_rejects_truncated_label_connection(self):
        node = make_graphql_node()
        node["labels"]["pageInfo"]["hasNextPage"] = True
        client, _ = self.make_client(FakeResponse(make_graphql_response([node])))
        with self.assertRaisesRegex(PrQueueError, "labels are truncated"):
            client.list_ready()

    def test_rejects_graphql_errors_even_when_data_is_present(self):
        payload = json.loads(make_graphql_response())
        payload["errors"] = [{"message": "synthetic"}]
        client, _ = self.make_client(FakeResponse(json.dumps(payload).encode("utf-8")))
        with self.assertRaisesRegex(PrQueueError, "contains errors"):
            client.list_ready()

    def test_rejects_oversized_graphql_response_before_json_parse(self):
        client, _ = self.make_client(FakeResponse(b"x" * (1024 * 1024 + 1)))
        with self.assertRaisesRegex(PrQueueError, "exceeded the local size limit"):
            client.list_ready()

    def test_rejects_invalid_json_response(self):
        client, _ = self.make_client(FakeResponse(b"not-json"))
        with self.assertRaisesRegex(PrQueueError, "not valid bounded"):
            client.list_ready()

    def test_rejects_invalid_token_before_network(self):
        opener = FakeOpener(FakeResponse(b"{}"))
        with self.assertRaises(PrQueueError):
            GitHubPrQueueClient(
                owner="example-org", repo="termoose", token="not-a-token", opener=opener,
            )
        self.assertIsNone(opener.request)


if __name__ == "__main__":
    unittest.main()
