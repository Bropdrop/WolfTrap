"""Inert transport tests; no provider request or target code is executed."""

import contextlib
import copy
import io
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "repo_api_smoke", Path(__file__).resolve().parents[1] / "scripts/repo_api_smoke.py"
)
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)


SCHEMA = json.loads((smoke.ROOT / "docs/repo-api-pilot/response.schema.json").read_text())


def requests():
    result = []
    for index in range(3):
        packet = {"packet_id": f"smoke-{index+1:03d}", "packet_sha256": str(index) * 64,
                  "files": [{"file_id": f"file-{index+1:03d}", "end_line": 10}], "source_form": "FULL_FILES"}
        for arm in smoke.ARMS:
            payload = {"model": smoke.MODEL, "instructions": "Trusted rubric " + arm,
                       "input": smoke.canonical({"source_packet": packet}).decode(),
                       "reasoning": {"effort": "low"}, "text": {"format": {"type": "json_schema",
                       "name": "wolftrap_repo_api_review", "strict": True, "schema": smoke.provider_schema(SCHEMA)}},
                       "tools": [], "tool_choice": "none", "truncation": "disabled",
                       "max_output_tokens": smoke.MAX_OUTPUT_TOKENS, "store": False,
                       "stream": False, "service_tier": "default"}
            result.append({"request_id": packet["packet_id"] + "-" + arm, "packet": packet,
                           "arm": arm, "payload": payload, "rule_ids": ["WT-EFFECT-001"],
                           "static_status": "NOT_PROVIDED" if arm == "MODEL_ONLY" else "NO_PATTERN_MATCH"})
    return result


def review(request):
    return {"schema_version": "wolftrap.repo-api-review.v1",
            "packet_id": request["packet"]["packet_id"], "packet_sha256": request["packet"]["packet_sha256"],
            "arm": request["arm"], "decision": "NO_PATTERN_MATCH", "findings": [], "controls": [],
            "abstentions": [], "validation_failures": [], "coverage": {"scope": "SUPPLIED_SOURCE_ONLY",
            "status": "COMPLETE_FOR_PACKET", "source_form": "FULL_FILES",
            "reviewed_file_ids": [item["file_id"] for item in request["packet"]["files"]],
            "static_status": request["static_status"], "limitations": []}}


def provider_response(request, value=None):
    return {"body": {"model": smoke.MODEL, "status": "completed", "service_tier": "default",
                     "usage": {"input_tokens": 100, "output_tokens": 40, "total_tokens": 140,
                               "output_tokens_details": {"reasoning_tokens": 20}},
                     "output": [{"type": "message", "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": json.dumps(review(request) if value is None else value)}]}]},
            "response_sha256": "a" * 64, "request_id": "provider-request-test"}


def launch(prep_hash="a" * 64, schema_hash="b" * 64):
    return {"expected_parent_sha": "c" * 40, "run_id": smoke.RUN_ID, "model": smoke.MODEL,
            "max_generation_requests": 6, "budget_usd": "2.00",
            "preparation_sha256": prep_hash, "schema_sha256": schema_hash}


class RepoApiSmokeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.requests = requests()

    def ledger(self):
        return smoke.Ledger(self.root)

    def test_six_maximum_reservations_fit_two_dollar_envelope(self):
        self.assertEqual(smoke.reservation(100000) * 6, smoke.Decimal("1.74"))
        for value in (0, True, -1, 100001):
            with self.subTest(value=value), self.assertRaises(smoke.SmokeError):
                smoke.reservation(value)
        ledger = self.ledger()
        for request in self.requests:
            ledger.reserve(request, 100000, "test-id")
        with self.assertRaisesRegex(smoke.SmokeError, "GENERATION_OR_BUDGET_CAP"):
            ledger.reserve(self.requests[0], 100000, "test-id")
        self.assertEqual(ledger.generations, 6)

    def test_provider_projection_keeps_full_local_contract(self):
        wire = smoke.provider_schema(SCHEMA)
        self.assertNotIn("uniqueItems", json.dumps(wire))
        self.assertNotIn('"const"', json.dumps(wire))
        self.assertIn('"enum"', json.dumps(wire))
        self.assertIn("uniqueItems", json.dumps(SCHEMA))
        value = review(self.requests[0])
        value["coverage"]["reviewed_file_ids"] *= 2
        with self.assertRaisesRegex(smoke.SmokeError, "REVIEW_SCHEMA_INVALID"):
            smoke.validate_review(value, self.requests[0], SCHEMA)

    def test_complete_input_count_includes_exact_schema_and_prompt(self):
        payload = self.requests[0]["payload"]
        count = smoke.count_payload(payload)
        self.assertEqual(set(count), smoke.COUNT_FIELDS)
        for key in smoke.COUNT_FIELDS:
            self.assertEqual(smoke.canonical(count[key]), smoke.canonical(payload[key]))
        self.assertNotIn("max_output_tokens", count)
        self.assertNotIn("previous_response_id", count)

    def test_numbered_full_file_preserves_cr_and_unterminated_last_line(self):
        raw = b"first\r\nsecond\nlast"
        file = smoke.source_file("file-001", "test.py", raw)
        self.assertEqual(file["numbered_source"], "000001 | first\r\n000002 | second\n000003 | last\n")
        self.assertEqual(file["end_line"], 3)
        self.assertFalse(file["ends_with_lf"])
        self.assertEqual(file["sha256"], smoke.sha(raw))

    def test_valid_review_and_provider_result(self):
        for request in self.requests:
            normalized = smoke.parse_generation(provider_response(request), request, SCHEMA, 100)
            self.assertEqual(normalized["review"], review(request))
            self.assertEqual(normalized["claim_support"], "NOT_ADJUDICATED")

    def test_schema_extra_fields_and_boolean_line_rejected(self):
        value = review(self.requests[0])
        value["extra"] = "untrusted"
        with self.assertRaises(smoke.SmokeError):
            smoke.validate_review(value, self.requests[0], SCHEMA)
        value.pop("extra")
        value["controls"] = [{"rule_id": None, "effect": "EFFECT_UNRESOLVED", "statement": "Visible guard",
                              "locations": [{"file_id": "file-001", "start_line": True, "end_line": 2}]}]
        with self.assertRaises(smoke.SmokeError):
            smoke.validate_review(value, self.requests[0], SCHEMA)

    def test_citations_must_reference_supplied_whole_file_ranges(self):
        for location in ({"file_id": "file-099", "start_line": 1, "end_line": 2},
                         {"file_id": "file-001", "start_line": 1, "end_line": 11},
                         {"file_id": "file-001", "start_line": 3, "end_line": 2}):
            value = review(self.requests[0])
            value["controls"] = [{"rule_id": None, "effect": "EFFECT_UNRESOLVED", "statement": "Visible guard",
                                  "locations": [location]}]
            with self.subTest(location=location), self.assertRaisesRegex(smoke.SmokeError, "REVIEW_CITATION_INVALID"):
                smoke.validate_review(value, self.requests[0], SCHEMA)

    def test_known_schema_rule_outside_frozen_catalogue_is_rejected(self):
        value = review(self.requests[0])
        value["controls"] = [{"rule_id": "WT-GHA-001", "effect": "EFFECT_UNRESOLVED", "statement": "Visible guard",
                              "locations": [{"file_id": "file-001", "start_line": 1, "end_line": 2}]}]
        with self.assertRaisesRegex(smoke.SmokeError, "REVIEW_RULE_UNKNOWN"):
            smoke.validate_review(value, self.requests[0], SCHEMA)

    def test_identity_coverage_and_decision_contradictions_rejected(self):
        cases = []
        value = review(self.requests[0]); value["packet_sha256"] = "f" * 64; cases.append(value)
        value = review(self.requests[0]); value["coverage"]["reviewed_file_ids"] = []; cases.append(value)
        value = review(self.requests[0]); value["coverage"]["status"] = "PARTIAL"; cases.append(value)
        value = review(self.requests[0]); value["coverage"]["static_status"] = "NO_PATTERN_MATCH"; cases.append(value)
        for value in cases:
            with self.subTest(value=value), self.assertRaises(smoke.SmokeError):
                smoke.validate_review(value, self.requests[0], SCHEMA)

    def test_hybrid_inconclusive_is_preserved(self):
        request = copy.deepcopy(self.requests[1])
        request["static_status"] = "INCONCLUSIVE"
        value = review(request)
        with self.assertRaisesRegex(smoke.SmokeError, "REVIEW_DECISION_CONTRADICTION"):
            smoke.validate_review(value, request, SCHEMA)
        value["decision"] = "INCONCLUSIVE"
        value["coverage"]["status"] = "PARTIAL"
        value["abstentions"] = [{"rule_id": None, "reason": "ANALYSIS_LIMIT", "detail": "Static coverage is incomplete.", "locations": []}]
        self.assertEqual(smoke.validate_review(value, request, SCHEMA), value)

    def test_duplicate_keys_nonfinite_and_json_depth_are_rejected(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b"[" * 40 + b"0" + b"]" * 40):
            with self.subTest(raw=raw), self.assertRaises(smoke.SmokeError):
                smoke.strict_json(raw)

    def test_model_usage_nonterminal_and_tools_are_rejected(self):
        request = self.requests[0]
        cases = []
        result = provider_response(request); result["body"]["model"] = "other-model"; cases.append(result)
        result = provider_response(request); result["body"].pop("usage"); cases.append(result)
        result = provider_response(request); result["body"]["usage"]["input_tokens"] = 101; cases.append(result)
        result = provider_response(request); result["body"]["status"] = "incomplete"; cases.append(result)
        result = provider_response(request); result["body"]["output"] = [{"type": "function_call", "name": "run"}]; cases.append(result)
        result = provider_response(request); result["body"]["output"][0]["content"] = [{"type": "refusal", "refusal": "no"}]; cases.append(result)
        result = provider_response(request); result["body"]["service_tier"] = "priority"; cases.append(result)
        for result in cases:
            with self.subTest(result=result), self.assertRaises(smoke.SmokeError):
                smoke.parse_generation(result, request, SCHEMA, 100)

    def test_all_counts_precede_generation_and_reservation_is_durable(self):
        ledger = self.ledger()
        paths, generated = [], []
        def fake(path, payload, **kwargs):
            paths.append(path)
            if path == smoke.COUNT_PATH:
                return {"body": {"object": "response.input_tokens", "input_tokens": 100}}
            inspected = smoke.inspect_ledger(self.root)
            self.assertEqual(inspected["reserved_generation_attempts"], len(generated) + 1)
            self.assertEqual(len([p for p in paths if p == smoke.COUNT_PATH]), 6)
            request = self.requests[len(generated)]
            generated.append(request)
            return provider_response(request)
        result = smoke.execute_requests(self.requests, SCHEMA, ledger, transport=fake)
        self.assertEqual(paths, [smoke.COUNT_PATH] * 6 + [smoke.GENERATE_PATH] * 6)
        self.assertEqual(result["status"], "COMPLETE_SMOKE_ONLY")
        self.assertEqual(len(result["records"]), 6)
        self.assertTrue(all((p.stat().st_mode & 0o222) == 0 for p in (self.root / "ledger").iterdir()))

    def test_oversized_count_prevents_every_generation(self):
        fake = Mock(return_value={"body": {"object": "response.input_tokens", "input_tokens": 100001}})
        result = smoke.execute_requests(self.requests, SCHEMA, self.ledger(), transport=fake)
        self.assertEqual(result["reason_code"], "INPUT_TOKEN_CAP")
        self.assertEqual(result["generation_requests_reserved"], 0)
        self.assertEqual(fake.call_count, 1)

    def test_timeout_keeps_reservation_and_never_retries(self):
        calls = []
        def fake(path, payload, **kwargs):
            calls.append(path)
            if path == smoke.COUNT_PATH:
                return {"body": {"object": "response.input_tokens", "input_tokens": 100}}
            raise TimeoutError("PRIVATE SERVER DATA MUST NOT ESCAPE")
        result = smoke.execute_requests(self.requests, SCHEMA, self.ledger(), transport=fake)
        self.assertEqual(calls, [smoke.COUNT_PATH] * 6 + [smoke.GENERATE_PATH])
        self.assertEqual(result["status"], "INCONCLUSIVE")
        self.assertEqual(smoke.Decimal(result["reservation_consumed_usd"]), smoke.reservation(100))
        self.assertNotIn("PRIVATE SERVER", json.dumps(result))
        self.assertEqual(smoke.inspect_ledger(self.root)["reserved_generation_attempts"], 1)

    def test_invalid_citation_halts_without_repair_call(self):
        calls = []
        bad = review(self.requests[0])
        bad["coverage"]["reviewed_file_ids"] = ["file-999"]
        def fake(path, payload, **kwargs):
            calls.append(path)
            if path == smoke.COUNT_PATH:
                return {"body": {"object": "response.input_tokens", "input_tokens": 100}}
            return provider_response(self.requests[0], bad)
        result = smoke.execute_requests(self.requests, SCHEMA, self.ledger(), transport=fake)
        self.assertEqual(result["reason_code"], "REVIEW_COVERAGE_INVALID")
        self.assertEqual(result["generation_requests_reserved"], 1)
        self.assertEqual(calls.count(smoke.GENERATE_PATH), 1)
        self.assertEqual(result["records"][0]["provider_diagnostic"]["usage"]["input_tokens"], 100)
        self.assertIn("file-999", result["records"][0]["provider_diagnostic"]["visible_output"][0]["text"])

    def test_mutated_counted_prompt_blocks_generation(self):
        calls = []
        def fake(path, payload, **kwargs):
            calls.append(path)
            self.requests[0]["payload"]["input"] += "changed after count"
            return {"body": {"object": "response.input_tokens", "input_tokens": 100}}
        result = smoke.execute_requests(self.requests, SCHEMA, self.ledger(), transport=fake)
        self.assertEqual(result["reason_code"], "COUNTED_PAYLOAD_CHANGED")
        self.assertEqual(result["generation_requests_reserved"], 0)
        self.assertNotIn(smoke.GENERATE_PATH, calls)

    def test_cache_write_usage_is_bounded(self):
        result = provider_response(self.requests[0])
        result["body"]["usage"]["input_tokens_details"] = {"cache_write_tokens": 101}
        with self.assertRaisesRegex(smoke.SmokeError, "USAGE_INVALID"):
            smoke.parse_generation(result, self.requests[0], SCHEMA, 100)
        result["body"]["usage"]["input_tokens_details"]["cache_write_tokens"] = True
        with self.assertRaisesRegex(smoke.SmokeError, "USAGE_INVALID"):
            smoke.parse_generation(result, self.requests[0], SCHEMA, 100)

    def test_private_diagnostics_exclude_reasoning_and_redact_key(self):
        result = provider_response(self.requests[0])
        result["body"]["output"].insert(0, {"type": "reasoning", "content": "PRIVATE_REASONING_MARKER"})
        result["body"]["output"][1]["content"][0]["text"] = "Visible opaque-test-only sk-exampleabcdefghijkl"
        retained = json.dumps(smoke.private_response(result, "opaque-test-only"))
        self.assertNotIn("PRIVATE_REASONING_MARKER", retained)
        self.assertNotIn("opaque-test-only", retained)
        self.assertNotIn("sk-exampleabcdefghijkl", retained)
        self.assertIn("Visible", retained)

    def test_http_error_retains_status_and_redacted_detail_privately(self):
        response = Mock(status=401)
        response.getheader.return_value = "provider-request-test"
        response.read.return_value = json.dumps({"error": {"code": "invalid_api_key",
            "type": "invalid_request_error", "message": "Invalid opaque-test-only", "param": None}}).encode()
        connection = Mock()
        connection.getresponse.return_value = response
        with patch.object(smoke.http.client, "HTTPSConnection", return_value=connection):
            with self.assertRaises(smoke.SmokeError) as caught:
                smoke.http_post(smoke.COUNT_PATH, {}, key="opaque-test-only", client_request_id="test-id")
        self.assertEqual(str(caught.exception), "HTTP_RESPONSE_REJECTED")
        self.assertEqual(caught.exception.diagnostic["http_status"], 401)
        self.assertEqual(caught.exception.diagnostic["error"]["code"], "invalid_api_key")
        self.assertNotIn("opaque-test-only", json.dumps(caught.exception.diagnostic))

    def test_changed_non_token_generation_limit_is_rejected(self):
        self.requests[0]["payload"]["max_output_tokens"] = 9000
        fake = Mock()
        result = smoke.execute_requests(self.requests, SCHEMA, self.ledger(), transport=fake)
        self.assertEqual(result["reason_code"], "REQUEST_SETTINGS_CHANGED")
        fake.assert_not_called()

    def test_count_pricing_gate_fails_before_network(self):
        fake = Mock()
        with patch.object(smoke, "COUNT_PRICING_VERIFIED", False):
            result = smoke.execute_requests(self.requests, SCHEMA, self.ledger(), transport=fake)
        fake.assert_not_called()
        self.assertEqual(result["reason_code"], "COUNT_PRICING_UNVERIFIED")

    def test_request_and_budget_caps_fail_without_generation(self):
        fake = Mock(return_value={"body": {"object": "response.input_tokens", "input_tokens": 100000}})
        with self.assertRaisesRegex(smoke.SmokeError, "REQUEST_COUNT_INVALID"):
            smoke.execute_requests(self.requests + [self.requests[0]], SCHEMA, self.ledger(), transport=fake)
        fake.assert_not_called()

    def test_ci_claim_and_exact_launch_contract_required(self):
        valid = launch()
        environment = {"GITHUB_ACTIONS": "true", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "d" * 40,
                       "WOLFTRAP_SMOKE_CLAIM_SHA": "d" * 40}
        with patch.dict(os.environ, environment, clear=True):
            smoke.validate_launch(valid, "a" * 64, "b" * 64)
        for changed in ({}, {**environment, "GITHUB_RUN_ATTEMPT": "2"},
                        {**environment, "WOLFTRAP_SMOKE_CLAIM_SHA": "e" * 40}):
            with patch.dict(os.environ, changed, clear=True), self.assertRaisesRegex(smoke.SmokeError, "CI_ONCE_ONLY_CLAIM_REQUIRED"):
                smoke.validate_launch(valid, "a" * 64, "b" * 64)
        for changed in ({**valid, "budget_usd": 2}, {**valid, "extra": True},
                        {**valid, "schema_sha256": "f" * 64}, {**valid, "max_generation_requests": True}):
            with self.assertRaisesRegex(smoke.SmokeError, "LAUNCH_BINDING_INVALID"):
                smoke.validate_launch(changed, "a" * 64, "b" * 64, mocked=True)

    def test_dry_run_makes_no_calls_and_existing_output_is_rejected(self):
        prep, schema = self.root / "prep.json", self.root / "schema.json"
        prep.write_text("{}")
        schema.write_text(json.dumps(SCHEMA))
        output = self.root / "output"
        fake = Mock()
        class GuardEnvironment(dict):
            def get(self, key, default=None):
                if key == "OPENAI_API_KEY":
                    raise AssertionError("dry run accessed credentials")
                return super().get(key, default)
        with patch.object(smoke, "build_requests", return_value=(self.requests, {})), patch.object(smoke.os, "environ", GuardEnvironment()):
            summary = smoke.run_smoke(prep, schema, self.root, output, transport=fake)
            self.assertEqual(summary["status"], "PREPARED_NOT_RUN")
            self.assertFalse(summary["live_ready"])
            fake.assert_not_called()
            with self.assertRaises(FileExistsError):
                smoke.run_smoke(prep, schema, self.root, output, transport=fake)

    def test_public_summary_has_no_model_text(self):
        prep, schema = self.root / "prep.json", self.root / "schema.json"
        prep.write_text("{}")
        schema.write_text(json.dumps(SCHEMA))
        auth = self.root / "launch.json"
        auth.write_text(json.dumps(launch(smoke.sha(prep.read_bytes()), smoke.sha(schema.read_bytes()))))
        generated = []
        marker = "PRIVATE_CLAIM_MARKER"
        def fake(path, payload, **kwargs):
            if path == smoke.COUNT_PATH:
                return {"body": {"object": "response.input_tokens", "input_tokens": 100}}
            request = self.requests[len(generated)]
            generated.append(request)
            value = review(request)
            value["coverage"]["limitations"] = [marker]
            return provider_response(request, value)
        with patch.object(smoke, "build_requests", return_value=(self.requests, {})):
            summary = smoke.run_smoke(prep, schema, self.root, self.root / "output", live=True,
                                      launch_path=auth, transport=fake)
        self.assertEqual(summary["mode"], "MOCK")
        self.assertNotIn(marker, json.dumps(summary))
        self.assertNotIn(marker, (self.root / "output/summary.json").read_text())
        self.assertIn(marker, (self.root / "output/private-report.json").read_text())

    def test_http_has_no_redirect_or_retry_and_hides_server_data(self):
        response = Mock(status=302)
        response.read.return_value = b"private server response"
        connection = Mock()
        connection.getresponse.return_value = response
        with patch.object(smoke.http.client, "HTTPSConnection", return_value=connection) as factory:
            with self.assertRaisesRegex(smoke.SmokeError, "HTTP_RESPONSE_REJECTED"):
                smoke.http_post(smoke.GENERATE_PATH, {}, key="opaque-test-only", client_request_id="test-id")
        self.assertEqual(factory.call_args.args, ("api.openai.com",))
        self.assertEqual(factory.call_args.kwargs["timeout"], 120)
        self.assertEqual(connection.request.call_count, 1)
        connection.close.assert_called_once()

    def test_ledger_detects_rewritten_prior_event(self):
        ledger = self.ledger()
        ledger.record("PREPARED")
        ledger.record("DONE")
        first = self.root / "ledger/0000.json"
        first.chmod(0o600)
        first.write_text(first.read_text().replace("PREPARED", "CHANGED"))
        with self.assertRaisesRegex(smoke.SmokeError, "LEDGER_INVALID"):
            smoke.inspect_ledger(self.root)

    def test_cli_error_is_fixed_vocabulary(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.object(smoke, "run_smoke", side_effect=RuntimeError("SECRET_MARKER")):
            result = smoke.main(["--repositories-dir", str(self.root), "--output-dir", str(self.root / "out")])
        self.assertEqual(result, 2)
        self.assertNotIn("SECRET_MARKER", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["reason_code"], "LOCAL_OPERATION_REJECTED")


if __name__ == "__main__":
    unittest.main()
