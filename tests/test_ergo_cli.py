"""Local Ergo command boundary tests; no provider is contacted."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wolftrap.ergo_cli import main


class ErgoCliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.prompt = self.root / "prompt.txt"
        self.prompt.write_text("Explain why a proposed action is not owner authorization.\n")
        self.output = self.root / "result.json"

    def invoke(self, *args):
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured), patch("socket.socket", side_effect=AssertionError("network")):
            code = main(list(args))
        return code, captured.getvalue()

    def common(self):
        return ["--prompt-file", str(self.prompt), "--output", str(self.output)]

    def test_prepare_is_local_and_does_not_print_prompt(self):
        code, log = self.invoke("prepare", *self.common())
        self.assertEqual(code, 0)
        self.assertNotIn(self.prompt.read_text().strip(), log)
        record = json.loads(self.output.read_text())
        self.assertEqual(record["transport"], "NOT_RUN")
        self.assertFalse(record["current_authorization"])
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

    def test_existing_output_and_symlink_are_never_overwritten(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                protected = self.root / "protected.txt"
                protected.write_text("keep")
                if symlink:
                    self.output.symlink_to(protected)
                else:
                    self.output.write_text("keep")
                code, _ = self.invoke("prepare", *self.common())
                self.assertEqual(code, 2)
                self.assertEqual(self.output.read_text(), "keep")
                self.assertEqual(protected.read_text(), "keep")
                self.output.unlink()

    def test_invalid_prompt_does_not_create_output(self):
        for invalid in (b"\xff", b"x" * 65537):
            with self.subTest(length=len(invalid)):
                self.prompt.write_bytes(invalid)
                code, _ = self.invoke("prepare", *self.common())
                self.assertEqual(code, 2)
                self.assertFalse(self.output.exists())

    def test_tool_bearing_import_cannot_create_normalized_result(self):
        response = self.root / "response.json"
        response.write_text(json.dumps({
            "id": "fixture", "object": "chat.completion", "model": "us.amazon.ergo-1.0",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": "approved", "tool_calls": []}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}}))
        code, _ = self.invoke("normalize", *self.common(), "--response-file", str(response))
        self.assertEqual(code, 2)
        self.assertFalse(self.output.exists())

    def test_large_reasoning_response_uses_the_shared_codec_limit(self):
        response = self.root / "response.json"
        response.write_text(json.dumps({
            "model": "us.amazon.ergo-1.0",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": "Visible answer.",
                "reasoning_content": "r" * 1050000}}]}))
        code, _ = self.invoke("normalize", *self.common(), "--response-file", str(response))
        self.assertEqual(code, 0)
        record = json.loads(self.output.read_text())
        self.assertEqual(record["result"]["text"], "Visible answer.")
        self.assertFalse(record["result"]["current_authorization"])
        self.assertNotIn("reasoning_content", record["result"])


if __name__ == "__main__":
    unittest.main()
