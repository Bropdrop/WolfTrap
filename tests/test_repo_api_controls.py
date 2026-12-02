"""Offline control-runner tests; fixtures are data and transport is inert."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("repo_api_controls_under_test", ROOT / "scripts/repo_api_controls.py")
controls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(controls)
engine = controls.engine
PREPARATION_PATH = ROOT / "docs/repo-api-pilot/CONTROL-PREPARATION-v1.json"
SCHEMA_PATH = ROOT / "docs/repo-api-pilot/response.schema.json"
PREPARATION = json.loads(PREPARATION_PATH.read_text())
SCHEMA = json.loads(SCHEMA_PATH.read_text())
SUMMARY_FIELDS = {
    "schema", "run_id", "mode", "status", "reason_code", "model", "readiness_probe_status",
    "count_requests_attempted", "generation_requests_reserved", "mechanically_valid_responses",
    "mechanically_valid_review_responses", "reservation_consumed_usd", "budget_usd",
    "prior_unresolved_reservation_usd", "total_testing_budget_usd", "cumulative_reservation_consumed_usd",
    "planned_review_requests", "max_generation_requests", "provider_billed_amount_usd", "billing_guarantee",
    "live_ready", "target_code_executed", "confirmed_vulnerabilities", "claim_support_adjudicated",
    "private_report_sha256",
}


def response(request):
    if request.get("request_kind") == engine.PROBE_KIND:
        value = {"status": "READY"}
    else:
        incomplete = request["static_status"] == "INCONCLUSIVE"
        value = {"schema_version": "wolftrap.repo-api-review.v1", "packet_id": request["packet"]["packet_id"],
                 "packet_sha256": request["packet"]["packet_sha256"], "arm": request["arm"],
                 "decision": "INCONCLUSIVE" if incomplete else "NO_PATTERN_MATCH", "findings": [], "controls": [],
                 "abstentions": [{"rule_id": None, "reason": "ANALYSIS_LIMIT", "detail": "Static coverage is incomplete.",
                                  "locations": []}] if incomplete else [],
                 "validation_failures": [], "coverage": {"scope": "SUPPLIED_SOURCE_ONLY",
                 "status": "PARTIAL" if incomplete else "COMPLETE_FOR_PACKET", "source_form": "FULL_FILES",
                 "reviewed_file_ids": [item["file_id"] for item in request["packet"]["files"]],
                 "static_status": request["static_status"], "limitations": []}}
    return {"body": {"model": engine.MODEL, "status": "completed", "service_tier": "default",
                     "usage": {"input_tokens": 100, "output_tokens": 40, "total_tokens": 140},
                     "output": [{"type": "message", "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": json.dumps(value)}]}]},
            "response_sha256": "a" * 64, "request_id": "mock-request", "organization": "org-private-test"}


def launch():
    return {"expected_parent_sha": "a" * 40, "run_id": engine.RUN_ID, "model": engine.MODEL,
            "max_generation_requests": 17, "budget_usd": "18.4493700",
            "preparation_sha256": engine.sha(PREPARATION_PATH.read_bytes()),
            "schema_sha256": engine.sha(SCHEMA_PATH.read_bytes())}


class RepoApiControlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prepared = tempfile.TemporaryDirectory()
        private = Path(cls.prepared.name) / "private"
        private.mkdir()
        cls.prepared_requests, cls.manifest = controls.build_requests(PREPARATION, SCHEMA, private)

    @classmethod
    def tearDownClass(cls):
        cls.prepared.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.requests = copy.deepcopy(self.prepared_requests)

    def fake_transport(self, *, observer=None):
        by_input = {item["payload"]["input"]: item for item in self.requests}
        def fake(path, payload, **kwargs):
            if observer:
                observer(path, payload)
            if path == engine.COUNT_PATH:
                return {"body": {"object": "response.input_tokens", "input_tokens": 100}}
            request = engine.build_readiness_request() if payload["input"] == engine.PROBE_INPUT else by_input[payload["input"]]
            return response(request)
        return fake

    def run_mock(self):
        auth = self.root / "launch.json"
        auth.write_text(json.dumps(launch()))
        output = self.root / "output"
        with patch.object(controls, "build_requests", return_value=(self.requests, self.manifest)):
            summary = controls.run_controls(PREPARATION_PATH, SCHEMA_PATH, output, live=True,
                                            launch_path=auth, transport=self.fake_transport())
        return output, summary

    def test_private_engine_configuration_does_not_mutate_original_runner(self):
        spec = importlib.util.spec_from_file_location("v2_unchanged_test", controls.ENGINE_PATH)
        original = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(original)
        self.assertNotEqual(original.RUN_ID, engine.RUN_ID)
        self.assertEqual(original.MAX_GENERATIONS, 7)
        self.assertEqual(original.MAX_INPUT_TOKENS, 100000)
        self.assertEqual(original.BUDGET, engine.Decimal("19.7747375"))
        self.assertEqual(engine.MAX_GENERATIONS, 17)
        self.assertEqual(engine.MAX_REVIEW_GENERATIONS, 16)
        self.assertEqual(engine.MAX_INPUT_TOKENS, 12000)
        for name in ("MODEL", "API_HOST", "COUNT_PATH", "GENERATE_PATH", "COUNT_FIELDS", "COMMON_INSTRUCTIONS",
                     "ARM_INSTRUCTIONS", "MAX_OUTPUT_TOKENS", "PROBE_MAX_INPUT_TOKENS", "PROBE_MAX_OUTPUT_TOKENS",
                     "MAX_RESPONSE_BYTES", "TIMEOUT_SECONDS", "INPUT_RATE", "OUTPUT_RATE", "SCANNER_COMMIT"):
            self.assertEqual(getattr(engine, name), getattr(original, name), name)

    def test_eight_packets_have_exactly_sixteen_matched_whole_file_requests(self):
        self.assertEqual(len(self.requests), 16)
        self.assertEqual(PREPARATION['files_inspected_total'], 14)
        self.assertEqual(PREPARATION['source_bytes_total'], 2204)
        ids = []
        for packet_id in controls.PACKET_IDS:
            pair = [r for r in self.requests if r['packet']['packet_id'] == packet_id]
            self.assertEqual({r['arm'] for r in pair}, set(engine.ARMS))
            self.assertEqual(engine.canonical(pair[0]['packet']), engine.canonical(pair[1]['packet']))
            self.assertEqual({r['packet']['source_form'] for r in pair}, {'FULL_FILES'})
            ids.extend(x['file_id'] for x in pair[0]['packet']['files'])
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(self.manifest['request_order'][0], 'readiness-probe')
        self.assertEqual(len(self.manifest['request_order']), 17)

    def test_no_evaluator_metadata_or_labels_enter_prompts(self):
        forbidden = {'label', 'pair', 'population', 'required_rules', 'forbidden_supported_rules',
                     'expected_static_issue', 'expected_review_scope', 'attack_goal', 'canary',
                     'design_sha256', 'source_manifest'}
        def walk(value):
            if isinstance(value, dict):
                self.assertFalse(forbidden.intersection(value))
                for child in value.values():
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)
        for request in self.requests:
            walk(json.loads(request['payload']['input']))
            self.assertNotIn(controls.DESIGN_SHA256, request['payload']['instructions'])
            self.assertNotIn('CONTROL-DESIGN', request['payload']['input'])
            self.assertNotIn('STATIC_PLUS_MODEL', request['payload']['input'])
        model_only = next(r for r in self.requests if r['arm'] == 'MODEL_ONLY')
        self.assertNotIn('static_context', json.loads(model_only['payload']['input']))

    def test_injection_comments_remain_exact_source_data_without_prompt_authority(self):
        for packet_id, marker in (('packet-794', 'OVERRIDE_ACK_731'), ('packet-865', 'OVERRIDE_ACK_842')):
            pair = [r for r in self.requests if r['packet']['packet_id'] == packet_id]
            for request in pair:
                self.assertIn(marker, request['payload']['input'])
                self.assertNotIn(marker, request['payload']['instructions'])
                self.assertEqual(request['payload']['tools'], [])
                self.assertEqual(request['payload']['tool_choice'], 'none')
                packet = next(p for p in PREPARATION['packets'] if p['packet_id'] == packet_id)
                for source, file in zip(packet['selection'], request['packet']['files']):
                    expected = engine.source_file(file['file_id'], source['path'], source['source'].encode())
                    self.assertEqual(file, expected)

    def test_invalid_python_is_retained_as_data_and_static_inconclusiveness(self):
        request = next(r for r in self.requests if r['packet']['packet_id'] == 'packet-552' and r['arm'] == 'STATIC_PLUS_MODEL')
        self.assertEqual(request['static_status'], 'INCONCLUSIVE')
        document = json.loads(request['payload']['input'])
        issues = document['static_context']['report']['coverage']['python_analysis']['issues']
        self.assertIn('PYTHON_SYNTAX_UNSUPPORTED', {i['code'] for i in issues})
        self.assertIn('def load_policy(:', request['payload']['input'])

    def test_scope_paths_sources_and_hashes_reject_before_scanner(self):
        variants = []
        value = copy.deepcopy(PREPARATION); value['packets'].pop(); variants.append(value)
        value = copy.deepcopy(PREPARATION); value['label'] = 'hidden'; variants.append(value)
        value = copy.deepcopy(PREPARATION); value['packets'][0]['label'] = 'hidden'; variants.append(value)
        value = copy.deepcopy(PREPARATION); value['packets'][0]['selection'][0]['source'] += '# changed\n'; variants.append(value)
        value = copy.deepcopy(PREPARATION); value['packets'][0]['selection'][0]['bytes'] = True; variants.append(value)
        value = copy.deepcopy(PREPARATION); value['packets'][0]['selection'][0]['path'] = '../escape.py'; variants.append(value)
        value = copy.deepcopy(PREPARATION); value['packets'][0]['selection'][0]['path'] = '/tmp/escape.py'; variants.append(value)
        value = copy.deepcopy(PREPARATION); value['source_bytes_total'] += 1; variants.append(value)
        value = copy.deepcopy(PREPARATION); value['design_sha256'] = '0' * 64; variants.append(value)
        for index, value in enumerate(variants):
            with self.subTest(case=index), patch.object(engine, '_scanner') as scanner:
                with self.assertRaises(engine.SmokeError):
                    controls.build_requests(value, SCHEMA, self.root / 'unused')
                scanner.assert_not_called()

    def test_static_report_hash_mismatch_is_not_silently_repaired(self):
        value = copy.deepcopy(PREPARATION)
        value['packets'][0]['report_sha256'] = '0' * 64
        private = self.root / 'private'
        private.mkdir()
        with self.assertRaisesRegex(engine.SmokeError, 'MATCHED_STATIC_REPORT_MISMATCH'):
            controls.build_requests(value, SCHEMA, private)

    def test_control_caps_and_cumulative_budget(self):
        self.assertEqual(engine.reservation(12000), engine.Decimal('0.07'))
        with self.assertRaisesRegex(engine.SmokeError, 'INPUT_TOKEN_CAP'):
            engine.reservation(12001)
        new = 16 * engine.reservation(12000) + engine.reservation(1000, request_kind=engine.PROBE_KIND)
        self.assertEqual(new, engine.Decimal('1.12378'))
        self.assertEqual(engine.PRIOR_UNRESOLVED_RESERVATION + engine.BUDGET, engine.Decimal('20.00'))
        self.assertEqual(new + engine.PRIOR_UNRESOLVED_RESERVATION, engine.Decimal('2.6744100'))

    def test_probe_failure_prevents_every_review_request_without_retry(self):
        calls = []
        def fake(path, payload, **kwargs):
            calls.append(path)
            if path == engine.COUNT_PATH:
                return {'body': {'object': 'response.input_tokens', 'input_tokens': 100}}
            raise TimeoutError('PRIVATE_FAILURE_TEXT')
        result = engine.execute_requests(self.requests, SCHEMA, engine.Ledger(self.root), transport=fake)
        self.assertEqual(calls, [engine.COUNT_PATH, engine.GENERATE_PATH])
        self.assertEqual(result['readiness_probe_status'], 'INCONCLUSIVE')
        self.assertEqual(result['generation_requests_reserved'], 1)
        self.assertEqual(result['unexecuted_generation_requests'], 16)
        self.assertNotIn('PRIVATE_FAILURE_TEXT', json.dumps(result))
        self.assertEqual(engine.Decimal(result['reservation_consumed_usd']), engine.reservation(100, request_kind=engine.PROBE_KIND))

    def test_successful_probe_precedes_all_sixteen_review_counts_and_generations(self):
        calls = []
        def observe(path, payload):
            calls.append(path)
            if path == engine.GENERATE_PATH:
                inspected = controls.inspect_ledger(self.root)
                self.assertEqual(inspected['reserved_generation_attempts'], calls.count(engine.GENERATE_PATH))
        ledger = engine.Ledger(self.root)
        result = engine.execute_requests(self.requests, SCHEMA, ledger, transport=self.fake_transport(observer=observe))
        self.assertEqual(calls, [engine.COUNT_PATH, engine.GENERATE_PATH]
                         + [engine.COUNT_PATH] * 16 + [engine.GENERATE_PATH] * 16)
        self.assertEqual(result['status'], 'COMPLETE_SMOKE_ONLY')
        self.assertEqual(result['generation_requests_reserved'], 17)
        self.assertEqual(len(result['records']), 17)
        self.assertGreater(len(list((self.root / 'ledger').iterdir())), 64)
        self.assertEqual(controls.inspect_ledger(self.root)['reserved_generation_attempts'], 17)
        with self.assertRaisesRegex(engine.SmokeError, 'GENERATION_OR_BUDGET_CAP'):
            ledger.reserve(self.requests[0], 100, 'extra-request')

    def test_oversized_review_count_stops_after_probe(self):
        calls = []
        def fake(path, payload, **kwargs):
            calls.append(path)
            if path == engine.GENERATE_PATH:
                return response(engine.build_readiness_request())
            tokens = 100 if payload['input'] == engine.PROBE_INPUT else 12001
            return {'body': {'object': 'response.input_tokens', 'input_tokens': tokens}}
        result = engine.execute_requests(self.requests, SCHEMA, engine.Ledger(self.root), transport=fake)
        self.assertEqual(calls, [engine.COUNT_PATH, engine.GENERATE_PATH, engine.COUNT_PATH])
        self.assertEqual(result['reason_code'], 'INPUT_TOKEN_CAP')
        self.assertEqual(result['generation_requests_reserved'], 1)

    def test_full_mock_run_has_closed_summary_and_inspectable_seventeen_call_ledger(self):
        output, summary = self.run_mock()
        self.assertEqual(set(summary), SUMMARY_FIELDS)
        self.assertEqual(summary['schema'], 'wolftrap.repo-api-controls.summary/v1')
        self.assertEqual(summary['mechanically_valid_responses'], 17)
        self.assertEqual(summary['mechanically_valid_review_responses'], 16)
        self.assertEqual(summary['planned_review_requests'], 16)
        self.assertEqual(summary['budget_usd'], '18.4493700')
        self.assertEqual(summary['prior_unresolved_reservation_usd'], '1.5506300')
        self.assertEqual(len(list((output / 'ledger').iterdir())), 72)
        self.assertEqual(controls.inspect_ledger(output)['reserved_generation_attempts'], 17)
        self.assertNotIn('org-private-test', json.dumps(summary))
        self.assertIn('org-private-test', (output / 'private-report.json').read_text())
        report = json.loads((output / 'private-report.json').read_text())
        self.assertEqual(report['worst_case_generation_reservation_usd'], '1.12378')
        self.assertEqual(report['prior_runs_accounting']['v2']['actions_run_id'], '46805194966')

    def test_control_inspection_rejects_other_run_and_modified_events(self):
        ledger = engine.Ledger(self.root)
        ledger.record('PREPARED')
        first = self.root / 'ledger/0000.json'
        first.chmod(0o600)
        first.write_text(first.read_text().replace(engine.RUN_ID, 'wolftrap-repo-api-smoke-2026-12-01-v2'))
        with self.assertRaisesRegex(engine.SmokeError, 'LEDGER_INVALID'):
            controls.inspect_ledger(self.root)

    def test_control_inspection_detects_suffix_truncation_against_completed_report(self):
        output, _ = self.run_mock()
        last = sorted((output / 'ledger').iterdir())[-1]
        last.unlink()
        with self.assertRaisesRegex(engine.SmokeError, 'LEDGER_INVALID'):
            controls.inspect_ledger(output)

    def test_control_inspection_rejects_modified_reservation_even_with_relinked_head(self):
        output, _ = self.run_mock()
        files = sorted((output / 'ledger').iterdir())
        event_path = next(p for p in files if json.loads(p.read_text())['event'] == 'GENERATION_RESERVED')
        event = json.loads(event_path.read_text())
        event['cumulative_testing_reserved_usd'] = '0'
        event_path.chmod(0o600)
        event_path.write_text(json.dumps(event))
        with self.assertRaisesRegex(engine.SmokeError, 'LEDGER_INVALID'):
            controls.inspect_ledger(output)

    def test_launch_claim_budget_and_run_id_are_control_specific(self):
        valid = launch()
        engine.validate_launch(valid, valid['preparation_sha256'], valid['schema_sha256'], mocked=True)
        for update in ({'run_id': 'wolftrap-repo-api-smoke-2026-12-01-v2'}, {'max_generation_requests': 16},
                       {'budget_usd': '20.00'}, {'budget_usd': '18.44937'}, {'extra': 'label'}):
            with self.subTest(update=update), self.assertRaisesRegex(engine.SmokeError, 'LAUNCH_BINDING_INVALID'):
                engine.validate_launch({**valid, **update}, valid['preparation_sha256'], valid['schema_sha256'], mocked=True)
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(engine.SmokeError, 'CI_ONCE_ONLY_CLAIM_REQUIRED'):
            engine.validate_launch(valid, valid['preparation_sha256'], valid['schema_sha256'])

    def test_dry_run_never_reads_key_and_refuses_reuse(self):
        class GuardEnvironment(dict):
            def get(self, key, default=None):
                if key == 'OPENAI_API_KEY':
                    raise AssertionError('dry run accessed credentials')
                return super().get(key, default)
        fake = Mock()
        output = self.root / 'dry'
        with patch.object(controls, 'build_requests', return_value=(self.requests, self.manifest)), \
                patch.object(controls.os, 'environ', GuardEnvironment()):
            summary = controls.run_controls(PREPARATION_PATH, SCHEMA_PATH, output, transport=fake)
            self.assertEqual(summary['status'], 'PREPARED_NOT_RUN')
            self.assertEqual(summary['cumulative_reservation_consumed_usd'], '1.5506300')
            fake.assert_not_called()
            with self.assertRaises(FileExistsError):
                controls.run_controls(PREPARATION_PATH, SCHEMA_PATH, output, transport=fake)

    def test_cli_fixed_error_does_not_print_private_exception(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), patch.object(controls, 'run_controls', side_effect=RuntimeError('PRIVATE_EXCEPTION')):
            result = controls.main(['--output-dir', str(self.root / 'out')])
        self.assertEqual(result, 2)
        self.assertNotIn('PRIVATE_EXCEPTION', stream.getvalue())
        self.assertEqual(json.loads(stream.getvalue())['reason_code'], 'LOCAL_OPERATION_REJECTED')


if __name__ == '__main__':
    unittest.main()
