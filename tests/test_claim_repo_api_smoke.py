"""Once-only activation gate: synthetic Git histories and mocked HTTPS only."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "claim_repo_api_smoke", ROOT / "scripts/claim_repo_api_smoke.py"
)
claim = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(claim)
SECRET_MARKER = "synthetic-private-token-never-print"
PREVIOUS_RUN_ID = "wolftrap-repo-api-smoke-2026-12-01-v1"
PREVIOUS_CLAIM_REF = "refs/heads/research/api-smoke-claim-2026-12-01-v1"
PREVIOUS_LAUNCH_PATH = "docs/repo-api-pilot/LAUNCH.json"


class Response:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self.body = body
        self.read_sizes = []

    def read(self, size: int) -> bytes:
        self.read_sizes.append(size)
        return self.body[:size]


class ClaimRepoApiSmokeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="wolftrap-claim-fixture-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.root = self.directory / "repo"
        self.root.mkdir()
        self.git("init", "--quiet")
        self.preparation = self.root / claim.PREPARATION_PATH
        self.schema = self.root / claim.SCHEMA_PATH
        self.launch_path = self.root / claim.LAUNCH_PATH
        self.preparation.parent.mkdir(parents=True)
        self.preparation.write_bytes(b'{"state":"OFFLINE_FIXTURE"}\n')
        self.schema.write_bytes(b'{"type":"object"}\n')
        self.previous_launch = self.root / PREVIOUS_LAUNCH_PATH
        self.previous_launch_bytes = json.dumps({
            "run_id": PREVIOUS_RUN_ID, "max_generation_requests": 6,
            "budget_usd": "2.00", "state": "INERT_PREVIOUS_LAUNCH_FIXTURE",
        }, sort_keys=True).encode() + b"\n"
        self.previous_launch.write_bytes(self.previous_launch_bytes)
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "synthetic preparation")
        self.parent = self.git("rev-parse", "HEAD").decode().strip()
        self.git("update-ref", PREVIOUS_CLAIM_REF, self.parent)
        self.launch = {
            "expected_parent_sha": self.parent,
            "run_id": claim.RUN_ID,
            "model": claim.MODEL,
            "max_generation_requests": 7,
            "budget_usd": "19.7747375",
            "preparation_sha256": hashlib.sha256(self.preparation.read_bytes()).hexdigest(),
            "schema_sha256": hashlib.sha256(self.schema.read_bytes()).hexdigest(),
        }
        self.write_launch(self.launch)
        self.git("add", claim.LAUNCH_PATH)
        self.git("commit", "--quiet", "-m", "synthetic activation")
        self.output = self.directory / "github-output"
        self.output.touch()
        self.event_path = self.directory / "event.json"
        self.env = {
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REPOSITORY": claim.REPOSITORY,
            "GITHUB_REF": claim.SOURCE_REF,
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_TOKEN": SECRET_MARKER,
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_EVENT_PATH": str(self.event_path),
        }
        self.refresh_context()

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=WolfTrap fixture",
             "-c", "user.email=fixture@example.com", "-c", "commit.gpgsign=false",
             "-c", "init.defaultBranch=fixture", "-C", str(self.root), *args],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
        ).stdout

    def write_launch(self, value):
        self.launch_path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")

    def refresh_context(self):
        self.head = self.git("rev-parse", "HEAD").decode().strip()
        parent = self.git("rev-parse", "HEAD^").decode().strip()
        self.env["GITHUB_SHA"] = self.head
        self.event = {"ref": claim.SOURCE_REF, "before": parent, "after": self.head,
                      "deleted": False, "repository": {"full_name": claim.REPOSITORY}}
        self.event_path.write_text(json.dumps(self.event), encoding="utf-8")

    def amend_launch(self, value):
        self.write_launch(value)
        self.git("add", claim.LAUNCH_PATH)
        self.git("commit", "--quiet", "--amend", "--no-edit")
        self.refresh_context()

    def http(self, status=201, body=None):
        if body is None:
            body = json.dumps({"ref": claim.CLAIM_REF,
                               "object": {"type": "commit", "sha": self.head}}).encode()
        response = Response(status, body)
        connection = Mock()
        connection.getresponse.return_value = response
        return Mock(return_value=connection), connection, response

    def invoke(self, *, env=None, event=None, factory=None, check_only=False,
               read_event_file=False, extra_args=(), git_read=None):
        if factory is None:
            factory, _, _ = self.http()
        stdout, stderr = io.StringIO(), io.StringIO()
        args = ["--launch", claim.LAUNCH_PATH, *extra_args]
        if check_only:
            args.append("--check-only")
        with (redirect_stdout(stdout), redirect_stderr(stderr),
              patch("socket.socket", side_effect=AssertionError("live sockets forbidden")),
              patch("http.client.HTTPSConnection", side_effect=AssertionError("unmocked HTTP forbidden"))):
            code = claim.main(
                args, env=self.env if env is None else env,
                event=None if read_event_file else self.event if event is None else event,
                root=self.root, git_read=git_read, connection_factory=factory,
            )
        self.assertEqual(stderr.getvalue(), "")
        self.assertNotIn(SECRET_MARKER, stdout.getvalue())
        return code, json.loads(stdout.getvalue()), factory

    def assert_preflight_block(self, **kwargs):
        code, result, factory = self.invoke(**kwargs)
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "BLOCKED")
        factory.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"")
        return result

    def test_first_claim_uses_one_fixed_create_request_and_emits_claim_output(self):
        factory, connection, response = self.http()
        code, result, _ = self.invoke(factory=factory, read_event_file=True)
        self.assertEqual((code, result["status"]), (0, "CLAIMED"))
        self.assertEqual(result["claim_sha"], self.head)
        self.assertTrue(result["claim_confirmed"])
        self.assertEqual(self.output.read_text(), f"claim_sha={self.head}\n")
        factory.assert_called_once()
        args, kwargs = factory.call_args
        self.assertEqual(args, ("api.github.com",))
        self.assertEqual(kwargs["port"], 443)
        self.assertEqual(kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(kwargs["context"].check_hostname)
        connection.request.assert_called_once()
        args, kwargs = connection.request.call_args
        self.assertEqual(args, ("POST", "/repos/Bropdrop/WolfTrap/git/refs"))
        self.assertEqual(json.loads(kwargs["body"]), {"ref": claim.CLAIM_REF, "sha": self.head})
        self.assertNotEqual(json.loads(kwargs["body"])["ref"], PREVIOUS_CLAIM_REF)
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer " + SECRET_MARKER)
        self.assertEqual(response.read_sizes, [claim.MAX_RESPONSE_BYTES + 1])
        connection.close.assert_called_once()
        self.assertEqual(self.previous_launch.read_bytes(), self.previous_launch_bytes)
        self.assertEqual(self.git("rev-parse", PREVIOUS_CLAIM_REF).decode().strip(), self.parent)

    def test_previous_launch_path_and_identity_cannot_authorize_new_trial(self):
        result = self.assert_preflight_block(extra_args=("--launch", PREVIOUS_LAUNCH_PATH))
        self.assertEqual(result["reason"], "LAUNCH_PATH_NOT_FIXED")
        for update in ({"run_id": PREVIOUS_RUN_ID},
                       {"max_generation_requests": 6}, {"budget_usd": "2.00"}):
            with self.subTest(field=next(iter(update))):
                self.amend_launch({**self.launch, **update})
                result = self.assert_preflight_block()
                self.assertEqual(result["reason"], "LAUNCH_LIMITS_MISMATCH")

    def test_previous_claim_response_cannot_authorize_new_trial(self):
        body = json.dumps({"ref": PREVIOUS_CLAIM_REF,
                           "object": {"type": "commit", "sha": self.head}}).encode()
        factory, connection, _ = self.http(201, body)
        code, result, _ = self.invoke(factory=factory)
        self.assertEqual((code, result["reason"]), (2, "CLAIM_RESPONSE_MISMATCH"))
        self.assertTrue(result["claim_attempted"])
        self.assertFalse(result["claim_confirmed"])
        connection.request.assert_called_once()
        self.assertEqual(self.output.read_bytes(), b"")

    def test_existing_ref_rejects_replay_without_lookup_or_resume(self):
        first, first_connection, _ = self.http()
        code, _, _ = self.invoke(factory=first)
        self.assertEqual(code, 0)
        saved_output = self.output.read_bytes()
        repeat, connection, _ = self.http(422, json.dumps({"message": SECRET_MARKER}).encode())
        code, result, _ = self.invoke(factory=repeat)
        self.assertEqual((code, result["reason"]), (2, "CLAIM_HTTP_REJECTED"))
        self.assertTrue(result["claim_attempted"])
        self.assertFalse(result["claim_confirmed"])
        self.assertEqual(self.output.read_bytes(), saved_output)
        first_connection.request.assert_called_once()
        connection.request.assert_called_once()
        self.assertEqual(connection.request.call_args.args[0], "POST")

    def test_timeout_after_send_is_unconfirmed_and_never_retried(self):
        factory, connection, _ = self.http()
        connection.getresponse.side_effect = TimeoutError(SECRET_MARKER)
        code, result, _ = self.invoke(factory=factory)
        self.assertEqual((code, result["reason"]), (2, "CLAIM_REQUEST_UNCONFIRMED"))
        self.assertTrue(result["claim_attempted"])
        self.assertFalse(result["claim_confirmed"])
        connection.request.assert_called_once()
        factory.assert_called_once()
        self.assertEqual(self.output.read_bytes(), b"")

    def test_http_failure_redirect_or_ambiguous_success_never_emits_output(self):
        cases = [
            (409, b"conflict " + SECRET_MARKER.encode()),
            (422, b"already exists " + SECRET_MARKER.encode()),
            (503, b"retry later"),
            (301, b"redirect"),
            (307, b"redirect"),
            (200, b"{}"),
            (201, b"not-json " + SECRET_MARKER.encode()),
            (201, b"x" * (claim.MAX_RESPONSE_BYTES + 1)),
            (201, json.dumps({"ref": "refs/heads/other", "object": {"type": "commit", "sha": self.head}}).encode()),
            (201, json.dumps({"ref": claim.CLAIM_REF, "object": {"type": "commit", "sha": "f" * 40}}).encode()),
            (201, json.dumps({"ref": claim.CLAIM_REF, "object": {"type": "blob", "sha": self.head}}).encode()),
            (201, b'{"ref":"one","ref":"two"}'),
            (201, b"[]"),
        ]
        for status, body in cases:
            with self.subTest(status=status, size=len(body)):
                factory, connection, _ = self.http(status, body)
                code, result, _ = self.invoke(factory=factory)
                self.assertEqual((code, result["status"]), (2, "BLOCKED"))
                connection.request.assert_called_once()
                self.assertEqual(connection.request.call_args.args[0], "POST")
                self.assertEqual(self.output.read_bytes(), b"")

    def test_check_only_needs_neither_token_nor_output_and_never_connects(self):
        env = {key: value for key, value in self.env.items()
               if key not in {"GITHUB_TOKEN", "GITHUB_OUTPUT"}}
        code, result, factory = self.invoke(env=env, check_only=True)
        self.assertEqual((code, result["status"]), (0, "CHECKED_ONLY"))
        self.assertEqual(result["head_sha"], self.head)
        self.assertNotIn("claim_sha", result)
        factory.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"")

    def test_wrong_environment_ref_repository_sha_and_retry_block_before_http(self):
        cases = {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REPOSITORY": "someone/WolfTrap",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_SHA": "a" * 40,
        }
        for key, value in cases.items():
            with self.subTest(key=key):
                self.assert_preflight_block(env={**self.env, key: value})

    def test_wrong_event_ref_repository_after_before_and_deletion_block(self):
        cases = [
            {"ref": "refs/heads/main"},
            {"repository": {"full_name": "someone/WolfTrap"}},
            {"after": "b" * 40},
            {"before": "c" * 40},
            {"deleted": True},
        ]
        for update in cases:
            with self.subTest(field=next(iter(update))):
                self.assert_preflight_block(event={**self.event, **update})

    def test_launch_exact_keys_limits_and_parent_are_enforced(self):
        cases = [
            {**self.launch, "unexpected": True},
            {key: value for key, value in self.launch.items() if key != "model"},
            {**self.launch, "expected_parent_sha": "d" * 40},
            {**self.launch, "run_id": "another-run"},
            {**self.launch, "model": "another-model"},
            {**self.launch, "max_generation_requests": 8},
            {**self.launch, "max_generation_requests": 7.0},
            {**self.launch, "budget_usd": 19.7747375},
            {**self.launch, "budget_usd": "20.00"},
            {**self.launch, "budget_usd": "19.77473750"},
            {**self.launch, "preparation_sha256": "f" * 64},
            {**self.launch, "schema_sha256": "e" * 64},
            {**self.launch, "schema_sha256": SECRET_MARKER},
        ]
        for index, value in enumerate(cases):
            with self.subTest(index=index):
                self.amend_launch(value)
                self.assert_preflight_block()

    def test_frozen_input_tampering_and_symlink_block(self):
        for source in (self.preparation, self.schema):
            original = source.read_bytes()
            with self.subTest(path=source.name, mode="tamper"):
                source.write_bytes(original + b" ")
                result = self.assert_preflight_block()
                self.assertEqual(result["reason"], "FROZEN_HASH_MISMATCH")
                source.write_bytes(original)
            with self.subTest(path=source.name, mode="symlink"):
                other = self.directory / "same-bytes"
                other.write_bytes(original)
                source.unlink()
                source.symlink_to(other)
                result = self.assert_preflight_block()
                self.assertEqual(result["reason"], "REPOSITORY_INPUT_SYMLINK")
                source.unlink()
                source.write_bytes(original)

    def test_launch_worktree_must_equal_head_blob(self):
        self.launch_path.write_text(json.dumps(self.launch, indent=4) + "\n")
        result = self.assert_preflight_block()
        self.assertEqual(result["reason"], "LAUNCH_WORKTREE_MISMATCH")

    def test_launch_absent_from_head_blocks_even_if_local_file_exists(self):
        self.git("rm", "--cached", "--quiet", claim.LAUNCH_PATH)
        self.git("commit", "--quiet", "--amend", "--allow-empty", "--no-edit")
        self.refresh_context()
        result = self.assert_preflight_block()
        self.assertEqual(result["reason"], "LAUNCH_NOT_REGULAR_HEAD_FILE")

    def test_launch_already_in_parent_blocks_new_activation_commit(self):
        self.write_launch({**self.launch, "expected_parent_sha": self.head})
        self.git("add", claim.LAUNCH_PATH)
        self.git("commit", "--quiet", "-m", "synthetic attempted second activation")
        self.refresh_context()
        result = self.assert_preflight_block()
        self.assertEqual(result["reason"], "LAUNCH_ALREADY_IN_PARENT")

    def test_activation_commit_cannot_hide_other_file_changes(self):
        (self.root / "hidden-code-change.py").write_text("print('inert fixture; never executed')\n")
        self.git("add", "hidden-code-change.py")
        self.git("commit", "--quiet", "--amend", "--no-edit")
        self.refresh_context()
        result = self.assert_preflight_block()
        self.assertEqual(result["reason"], "ACTIVATION_DIFF_NOT_LAUNCH_ONLY")

    def test_merge_commit_cannot_activate_even_with_first_parent_matching(self):
        # Create a synthetic merge object, without checking out or executing
        # another branch. The second parent is a different inert root commit.
        tree = self.git("rev-parse", "HEAD^{tree}").decode().strip()
        other = self.git("commit-tree", tree, "-m", "synthetic second parent").decode().strip()
        merged = self.git("commit-tree", tree, "-p", self.parent, "-p", other,
                          "-m", "synthetic merge activation").decode().strip()
        self.git("update-ref", "HEAD", merged)
        self.refresh_context()
        result = self.assert_preflight_block()
        self.assertEqual(result["reason"], "SINGLE_PARENT_REQUIRED")

    def test_missing_or_invalid_github_token_blocks_before_request(self):
        for value in (None, "", "has\nnewline", " ", "x" * 8193):
            with self.subTest(kind=type(value).__name__, length=len(value) if value else 0):
                env = dict(self.env)
                if value is None:
                    del env["GITHUB_TOKEN"]
                else:
                    env["GITHUB_TOKEN"] = value
                self.assert_preflight_block(env=env)

    def test_missing_output_channel_does_not_consume_reservation(self):
        env = {key: value for key, value in self.env.items() if key != "GITHUB_OUTPUT"}
        result = self.assert_preflight_block(env=env)
        self.assertEqual(result["reason"], "GITHUB_OUTPUT_UNAVAILABLE")

    def test_malformed_duplicate_or_oversized_event_never_connects(self):
        for data in (b"{" + SECRET_MARKER.encode(), b'{"ref":"a","ref":"b"}',
                     b" " * (claim.MAX_EVENT_BYTES + 1)):
            with self.subTest(size=len(data)):
                self.event_path.write_bytes(data)
                self.assert_preflight_block(read_event_file=True)

    def test_nonfixed_launch_path_and_invalid_cli_do_not_echo_input(self):
        result = self.assert_preflight_block(extra_args=("--launch", SECRET_MARKER))
        self.assertEqual(result["reason"], "LAUNCH_PATH_NOT_FIXED")
        result = self.assert_preflight_block(extra_args=("--unknown", SECRET_MARKER))
        self.assertEqual(result["reason"], "CLI_ARGUMENTS_INVALID")


if __name__ == "__main__":
    unittest.main()
