"""Fixed control-trial claim: inert Git fixtures and mocked HTTPS only."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]


def owned_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke = owned_module("_test_original_smoke_claim", "claim_repo_api_smoke.py")
claim = owned_module("_test_controls_claim", "claim_repo_api_controls.py")
TOKEN = "synthetic-control-claim-private-token"
OLD_REFS = (
    "refs/heads/research/api-smoke-claim-2026-12-01-v1",
    "refs/heads/research/api-smoke-claim-2026-12-01-v2",
)
OLD_LAUNCHES = (
    "docs/repo-api-pilot/LAUNCH.json",
    "docs/repo-api-pilot/LAUNCH-v2.json",
)


class ClaimRepoApiControlsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="wolftrap-control-claim-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.root = self.directory / "repo"
        self.root.mkdir()
        self.git("init", "--quiet")
        self.preparation = self.root / claim.PREPARATION_PATH
        self.schema = self.root / claim.SCHEMA_PATH
        self.launch_path = self.root / claim.LAUNCH_PATH
        self.preparation.parent.mkdir(parents=True)
        self.preparation.write_bytes(b'{"state":"INERT_CONTROL_FIXTURE"}\n')
        self.schema.write_bytes(b'{"type":"object"}\n')
        self.old_bytes = {}
        for index, path in enumerate(OLD_LAUNCHES, 1):
            content = json.dumps({"run_id": f"previous-inert-run-{index}"}).encode() + b"\n"
            (self.root / path).write_bytes(content)
            self.old_bytes[path] = content
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "inert controls preparation")
        self.parent = self.git("rev-parse", "HEAD").decode().strip()
        for ref in OLD_REFS:
            self.git("update-ref", ref, self.parent)
        self.launch = {
            "expected_parent_sha": self.parent,
            "run_id": "wolftrap-repo-api-controls-2026-12-01-v1",
            "model": "gpt-6.1-terra",
            "max_generation_requests": 17,
            "budget_usd": "18.4493700",
            "preparation_sha256": hashlib.sha256(self.preparation.read_bytes()).hexdigest(),
            "schema_sha256": hashlib.sha256(self.schema.read_bytes()).hexdigest(),
        }
        self.write_launch(self.launch)
        self.git("add", claim.LAUNCH_PATH)
        self.git("commit", "--quiet", "-m", "inert controls activation")
        self.output = self.directory / "github-output"
        self.output.touch()
        self.event_path = self.directory / "event.json"
        self.env = {
            "GITHUB_EVENT_NAME": "push", "GITHUB_REPOSITORY": claim.REPOSITORY,
            "GITHUB_REF": claim.SOURCE_REF, "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_TOKEN": TOKEN, "GITHUB_OUTPUT": str(self.output),
            "GITHUB_EVENT_PATH": str(self.event_path),
        }
        self.refresh()

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=WolfTrap fixture",
             "-c", "user.email=fixture@example.com", "-c", "commit.gpgsign=false",
             "-c", "init.defaultBranch=fixture", "-C", str(self.root), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=10,
        ).stdout

    def write_launch(self, value):
        self.launch_path.write_text(json.dumps(value, sort_keys=True) + "\n")

    def refresh(self):
        self.head = self.git("rev-parse", "HEAD").decode().strip()
        parent = self.git("rev-parse", "HEAD^").decode().strip()
        self.env["GITHUB_SHA"] = self.head
        self.event = {"ref": claim.SOURCE_REF, "before": parent, "after": self.head,
                      "deleted": False, "repository": {"full_name": claim.REPOSITORY}}
        self.event_path.write_text(json.dumps(self.event))

    def amend(self, value):
        self.write_launch(value)
        self.git("add", claim.LAUNCH_PATH)
        self.git("commit", "--quiet", "--amend", "--no-edit")
        self.refresh()

    def http(self, status=201, ref=None):
        response = Mock()
        response.status = status
        response.read.return_value = json.dumps({
            "ref": claim.CLAIM_REF if ref is None else ref,
            "object": {"type": "commit", "sha": self.head},
        }).encode()
        connection = Mock()
        connection.getresponse.return_value = response
        return Mock(return_value=connection), connection

    def invoke(self, args=None, *, env=None, event=None, factory=None):
        if factory is None:
            factory, _ = self.http()
        stdout, stderr = io.StringIO(), io.StringIO()
        with (redirect_stdout(stdout), redirect_stderr(stderr),
              patch("socket.socket", side_effect=AssertionError("live socket forbidden")),
              patch("http.client.HTTPSConnection", side_effect=AssertionError("unmocked HTTP forbidden"))):
            code = claim.main(
                ["--launch", claim.LAUNCH_PATH] if args is None else args,
                env=self.env if env is None else env,
                event=self.event if event is None else event,
                root=self.root, connection_factory=factory,
            )
        self.assertEqual(stderr.getvalue(), "")
        self.assertNotIn(TOKEN, stdout.getvalue())
        return code, json.loads(stdout.getvalue()), factory

    def blocked(self, **kwargs):
        code, result, factory = self.invoke(**kwargs)
        self.assertEqual((code, result["status"]), (2, "BLOCKED"))
        factory.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"")
        return result

    def test_valid_activation_creates_only_new_claim_and_preserves_old_records(self):
        factory, connection = self.http()
        code, result, _ = self.invoke(factory=factory)
        self.assertEqual((code, result["status"], result["run_id"]), (0, "CLAIMED", claim.RUN_ID))
        connection.request.assert_called_once()
        args, kwargs = connection.request.call_args
        self.assertEqual(args, ("POST", "/repos/Bropdrop/WolfTrap/git/refs"))
        self.assertEqual(json.loads(kwargs["body"]), {"ref": claim.CLAIM_REF, "sha": self.head})
        self.assertEqual(self.output.read_text(), f"claim_sha={self.head}\n")
        for path, content in self.old_bytes.items():
            self.assertEqual((self.root / path).read_bytes(), content)
        for ref in OLD_REFS:
            self.assertEqual(self.git("rev-parse", ref).decode().strip(), self.parent)

    def test_private_engine_does_not_reconfigure_smoke_module(self):
        self.assertEqual(smoke.RUN_ID, "wolftrap-repo-api-smoke-2026-12-01-v2")
        self.assertEqual(smoke.BUDGET_USD, "19.7747375")
        self.assertEqual(smoke.MAX_GENERATION_REQUESTS, 7)
        self.assertEqual(smoke.LAUNCH_PATH, OLD_LAUNCHES[1])
        self.assertIsNot(smoke, claim._engine)
        self.assertEqual(claim.validate_launch(self.root, env=self.env, event=self.event), self.head)

    def test_check_only_default_and_explicit_paths_need_no_token_or_network(self):
        env = {k: v for k, v in self.env.items() if k not in {"GITHUB_TOKEN", "GITHUB_OUTPUT"}}
        for args in (["--check-only"], ["--launch", claim.LAUNCH_PATH, "--check-only"]):
            with self.subTest(args=args):
                code, result, factory = self.invoke(args=args, env=env)
                self.assertEqual((code, result["status"]), (0, "CHECKED_ONLY"))
                self.assertEqual(result["run_id"], claim.RUN_ID)
                factory.assert_not_called()

    def test_old_launch_paths_and_contract_values_rejected_before_http(self):
        for path in OLD_LAUNCHES:
            with self.subTest(path=path):
                self.assertEqual(self.blocked(args=["--launch", path])["reason"], "LAUNCH_PATH_NOT_FIXED")
        changes = [
            {"run_id": "wolftrap-repo-api-smoke-2026-12-01-v1"},
            {"run_id": "wolftrap-repo-api-smoke-2026-12-01-v2"},
            {"max_generation_requests": 7}, {"max_generation_requests": 18},
            {"max_generation_requests": 17.0}, {"budget_usd": "2.00"},
            {"budget_usd": "19.7747375"}, {"budget_usd": "20.00"},
            {"budget_usd": 18.44937}, {"budget_usd": "18.44937"},
            {"model": "another-model"}, {"unexpected": True},
        ]
        for change in changes:
            with self.subTest(change=change):
                self.amend({**self.launch, **change})
                self.blocked()

    def test_old_claim_responses_never_authorize_new_trial(self):
        for ref in OLD_REFS:
            with self.subTest(ref=ref):
                factory, connection = self.http(ref=ref)
                code, result, _ = self.invoke(factory=factory)
                self.assertEqual((code, result["reason"]), (2, "CLAIM_RESPONSE_MISMATCH"))
                connection.request.assert_called_once()
                self.assertEqual(self.output.read_bytes(), b"")

    def test_existing_claim_or_ambiguous_failure_never_retries(self):
        for failure in (422, 307, "timeout"):
            with self.subTest(failure=failure):
                factory, connection = self.http(status=422 if failure == "timeout" else failure)
                if failure == "timeout":
                    connection.getresponse.side_effect = TimeoutError(TOKEN)
                code, result, _ = self.invoke(factory=factory)
                self.assertEqual((code, result["status"]), (2, "BLOCKED"))
                self.assertTrue(result["claim_attempted"])
                self.assertFalse(result["claim_confirmed"])
                connection.request.assert_called_once()
                factory.assert_called_once()
                self.assertEqual(self.output.read_bytes(), b"")

    def test_attempt_ref_parent_and_event_guards_remain_inherited(self):
        for key, value in (("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_REF", "refs/heads/main"),
                           ("GITHUB_EVENT_NAME", "workflow_dispatch"), ("GITHUB_SHA", "a" * 40)):
            with self.subTest(key=key):
                self.blocked(env={**self.env, key: value})
        self.assertEqual(self.blocked(event={**self.event, "before": "a" * 40})["reason"],
                         "PUSH_PARENT_MISMATCH")

    def test_control_preparation_hash_is_bound(self):
        self.preparation.write_bytes(b'{"changed":true}\n')
        self.assertEqual(self.blocked()["reason"], "FROZEN_HASH_MISMATCH")

    def test_launch_must_be_the_only_added_file(self):
        (self.root / "inert-extra.txt").write_text("inert extra activation change\n")
        self.git("add", "inert-extra.txt")
        self.git("commit", "--quiet", "--amend", "--no-edit")
        self.refresh()
        self.assertEqual(self.blocked()["reason"], "ACTIVATION_DIFF_NOT_LAUNCH_ONLY")

    def test_existing_launch_cannot_be_reused_in_new_commit(self):
        self.write_launch({**self.launch, "expected_parent_sha": self.head})
        self.git("add", claim.LAUNCH_PATH)
        self.git("commit", "--quiet", "-m", "inert attempted replay")
        self.refresh()
        self.assertEqual(self.blocked()["reason"], "LAUNCH_ALREADY_IN_PARENT")


if __name__ == "__main__":
    unittest.main()
