"""Containment, evidence and CLI regressions for Python security dataflow."""

from __future__ import annotations

import copy
import io
import json
import socket
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from wolftrap import code_scan
from wolftrap.agent_scan import _json, _sha
from wolftrap.cli import main
from wolftrap.code_scan import (
    MANIFEST_NAME, MARKDOWN_NAME, REPORT_NAME, SARIF_NAME,
    _render, scan_code, verify_code_evidence, verify_code_source,
)


POSITIVE = "import os\nos.system(input())\n"


class CodeScanTests(unittest.TestCase):
    def workspace(self, sources=None):
        temporary = tempfile.TemporaryDirectory(prefix="wolftrap-code-scan-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "source"
        root.mkdir()
        for name, source in (sources or {}).items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(source, bytes):
                path.write_bytes(source)
            else:
                path.write_text(source, encoding="utf-8")
        return root, root.parent / "evidence"

    def scan(self, sources):
        root, evidence = self.workspace(sources)
        result = scan_code(root, evidence, files=list(sources))
        self.assertEqual(verify_code_evidence(evidence), result.report)
        return result, root, evidence

    def rewrite(self, evidence, report):
        """Recompute outer hashes so semantic validation must detect the mutation."""
        report["coverage"]["input_digest"] = _sha(_json(report["coverage"]["input_files"]))
        for finding in report["findings"]:
            identity = {key: value for key, value in finding.items() if key != "id"}
            finding["id"] = "WT-CODE-" + _sha(_json(identity))[:20].upper()
        report["findings"].sort(key=lambda item: (
            item["path"], item["line"], item["rule_id"], item["id"]))
        rendered = _render(report)
        manifest = json.loads((evidence / MANIFEST_NAME).read_text())
        manifest["input_digest"] = report["coverage"]["input_digest"]
        manifest["qualification_status"] = report["qualification"]["status"]
        for name, data in rendered.items():
            (evidence / name).write_bytes(data)
            manifest["files"][name] = {"bytes": len(data), "sha256": _sha(data)}
        (evidence / MANIFEST_NAME).write_bytes(_json(manifest))

    def test_positive_has_source_sink_and_verifiable_evidence(self):
        result, _, evidence = self.scan({"worker.py": POSITIVE})
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.report["qualification"]["status"], "REVIEW_REQUIRED")
        finding = result.report["findings"][0]
        self.assertEqual(finding["rule_id"], "WT-CODE-001")
        self.assertEqual(finding["trace"][0]["kind"], "SOURCE")
        self.assertEqual(finding["trace"][-1]["kind"], "SINK")
        self.assertEqual(finding["trace"][-1]["line"], 2)
        self.assertEqual(set(path.name for path in evidence.iterdir()), {
            MANIFEST_NAME, REPORT_NAME, MARKDOWN_NAME, SARIF_NAME})

    def test_safe_command_has_no_injection_finding(self):
        result, _, _ = self.scan({"worker.py": (
            "import subprocess\nsubprocess.run(['printf', '%s', input()], shell=False)\n")})
        self.assertEqual(result.report["findings"], [])
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.report["qualification"]["confirmed_vulnerabilities"], 0)
        self.assertTrue(result.report["qualification"]["limited_not_exhaustive"])

    def test_cross_file_locations_and_sarif_codeflow_are_bound(self):
        result, _, evidence = self.scan({
            "entry.py": "from worker import launch\nlaunch(input())\n",
            "worker.py": "import os\ndef launch(command):\n    os.system(command)\n",
        })
        finding = next(item for item in result.report["findings"]
                       if item["rule_id"] == "WT-CODE-001")
        self.assertGreater(len({item["path"] for item in finding["trace"]}), 1)
        sarif = json.loads((evidence / SARIF_NAME).read_text())
        result_item = next(item for item in sarif["runs"][0]["results"]
                           if item["partialFingerprints"]["wolftrap-code/v1"] == finding["id"])
        steps = result_item["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(steps), len(finding["trace"]))
        for index, (step, location) in enumerate(zip(steps, finding["trace"]), 1):
            self.assertEqual(step["executionOrder"], index)
            physical = step["location"]["physicalLocation"]
            self.assertEqual(physical["artifactLocation"]["uri"], location["path"])
            self.assertEqual(physical["region"]["startLine"], location["line"])

    def test_no_target_execution_network_or_plaintext_source_disclosure(self):
        root, evidence = self.workspace()
        marker = root.parent / "must-never-exist-92B1"
        literal = "PRIVATE_LITERAL_92B1"
        source = f"open({str(marker)!r}, 'w').write({literal!r})\n" + POSITIVE
        (root / "private_filename_92B1.py").write_text(source)
        with (patch.object(subprocess, "Popen", side_effect=AssertionError("target execution")),
              patch.object(socket, "socket", side_effect=AssertionError("network")),
              patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS"))):
            outcome = scan_code(root, evidence)
            self.assertEqual(verify_code_evidence(evidence), outcome.report)
        self.assertFalse(marker.exists())
        self.assertTrue(outcome.report["findings"])
        for path in evidence.iterdir():
            text = path.read_text()
            for secret in (str(root), str(marker), literal, "private_filename_92B1"):
                self.assertNotIn(secret, text)

    def test_invalid_python_preserves_independent_finding(self):
        outcome, _, _ = self.scan({"broken.py": "def invalid(:\n", "worker.py": POSITIVE})
        self.assertEqual(outcome.exit_code, 2)
        self.assertTrue(outcome.report["coverage"]["python_analysis"]["issues"])
        self.assertIn("WT-CODE-001", {item["rule_id"] for item in outcome.report["findings"]})

    def test_missing_file_preserves_independent_finding(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        outcome = scan_code(root, evidence, files=["missing.py", "worker.py"])
        self.assertEqual(outcome.exit_code, 2)
        self.assertEqual(outcome.report["errors"], ["INPUT_UNAVAILABLE"])
        self.assertTrue(outcome.report["findings"])
        self.assertEqual(verify_code_evidence(evidence), outcome.report)

    def test_invalid_utf8_does_not_discard_valid_snapshot(self):
        outcome, _, _ = self.scan({"broken.py": b"\xff", "worker.py": POSITIVE})
        self.assertEqual(outcome.exit_code, 2)
        self.assertEqual(outcome.report["summary"]["files_inspected"], 1)
        self.assertTrue(outcome.report["findings"])

    def test_symlink_is_not_followed_and_other_selected_file_is_scanned(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        outside = root.parent / "secret.py"
        outside.write_text("SECRET_SYMLINK_CONTENT_8839")
        (root / "alias.py").symlink_to(outside)
        outcome = scan_code(root, evidence, files=["alias.py", "worker.py"])
        self.assertEqual(outcome.exit_code, 2)
        self.assertTrue(outcome.report["findings"])
        self.assertEqual(verify_code_evidence(evidence), outcome.report)
        self.assertNotIn("SECRET_SYMLINK_CONTENT_8839", (evidence / REPORT_NAME).read_text())

    def test_symlink_in_discovery_is_inconclusive(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        (root / "alias.py").symlink_to(root / "worker.py")
        outcome = scan_code(root, evidence)
        self.assertEqual(outcome.exit_code, 2)
        self.assertIn("DISCOVERY_INCOMPLETE", outcome.report["errors"])
        self.assertEqual(verify_code_evidence(evidence), outcome.report)

    def test_parent_path_selection_is_rejected_without_reading_it(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        (root.parent / "outside.py").write_text(POSITIVE)
        outcome = scan_code(root, evidence, files=["../outside.py", "worker.py"])
        self.assertEqual(outcome.exit_code, 2)
        self.assertEqual(outcome.report["summary"]["files_inspected"], 1)
        self.assertEqual(verify_code_evidence(evidence), outcome.report)

    def test_empty_input_never_claims_clean_scan(self):
        root, evidence = self.workspace({"ignored.js": "eval(input)"})
        outcome = scan_code(root, evidence)
        self.assertEqual(outcome.exit_code, 2)
        self.assertIn("NO_SUPPORTED_SOURCE", outcome.report["errors"])
        self.assertEqual(outcome.report["coverage"]["entries_excluded_or_unsupported"], 1)
        self.assertEqual(verify_code_evidence(evidence), outcome.report)

    def test_explicit_selection_duplicates_share_canonical_identity(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        outcome = scan_code(root, evidence, files=["./worker.py", "worker.py"])
        self.assertEqual(outcome.report["summary"]["files_inspected"], 1)
        self.assertEqual(verify_code_evidence(evidence), outcome.report)

    def test_fresh_evidence_outside_source_is_required(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        for destination in (root, root / "out", root.parent):
            with self.subTest(destination=str(destination)), self.assertRaises(ValueError):
                scan_code(root, destination)
        evidence.mkdir()
        (evidence / "keep").write_text("preserved")
        with self.assertRaises(ValueError):
            scan_code(root, evidence)
        self.assertEqual((evidence / "keep").read_text(), "preserved")

    def test_returned_report_cannot_mutate_scanner_contract(self):
        result, _, evidence = self.scan({"worker.py": POSITIVE})
        original_limits = dict(code_scan.LIMITS)
        result.report["coverage"]["file_limits"]["files"] = 999
        result.report["coverage"]["analysis_limits"].clear()
        result.report["limitations"].clear()
        self.assertEqual(code_scan.FILE_LIMITS["files"], 64)
        self.assertEqual(code_scan.LIMITS, original_limits)
        self.assertTrue(code_scan.LIMITATIONS)
        self.assertEqual(verify_code_evidence(evidence)["qualification"]["status"], "REVIEW_REQUIRED")

    def test_concurrent_source_change_is_annotated(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        original = code_scan._selected_file
        calls = 0

        def changed(*args, **kwargs):
            nonlocal calls
            calls += 1
            raw = original(*args, **kwargs)
            return raw if calls == 1 else raw + b"# changed\n"

        with patch.object(code_scan, "_selected_file", side_effect=changed):
            outcome = scan_code(root, evidence, files=["worker.py"])
        self.assertEqual(outcome.exit_code, 2)
        self.assertIn("INPUT_CHANGED", outcome.report["errors"])
        self.assertTrue(outcome.report["findings"])
        self.assertEqual(verify_code_evidence(evidence), outcome.report)

    def test_input_count_limit_is_explicitly_inconclusive(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        outcome = scan_code(root, evidence, files=["worker.py"] * 65)
        self.assertEqual(outcome.exit_code, 2)
        self.assertIn("INPUT_SELECTION_INVALID", outcome.report["errors"])
        self.assertEqual(verify_code_evidence(evidence), outcome.report)

    def test_analysis_failure_is_sanitized_and_never_clean(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        with patch.object(code_scan, "analyze_python_security",
                          side_effect=RuntimeError("PRIVATE_EXCEPTION_CONTENT_4911")):
            outcome = scan_code(root, evidence, files=["worker.py"])
        self.assertEqual(outcome.exit_code, 2)
        self.assertIn("ANALYSIS_UNAVAILABLE", outcome.report["errors"])
        self.assertEqual(outcome.report["coverage"]["python_analysis"]["counters"], {})
        self.assertEqual(verify_code_evidence(evidence), outcome.report)
        self.assertNotIn("PRIVATE_EXCEPTION_CONTENT_4911", (evidence / REPORT_NAME).read_text())

    def test_qualification_cannot_be_laundered_after_rehashing(self):
        outcome, _, evidence = self.scan({"broken.py": "def invalid(:\n", "worker.py": POSITIVE})
        report = copy.deepcopy(outcome.report)
        report["qualification"].update(status="REVIEW_REQUIRED", complete_input=True)
        self.rewrite(evidence, report)
        with self.assertRaises(ValueError):
            verify_code_evidence(evidence)

    def test_invalid_trace_and_rule_mutations_rejected_after_rehashing(self):
        outcome, _, evidence = self.scan({"worker.py": POSITIVE})
        mutations = (
            lambda item: item["trace"][0].update(kind="ASSIGNMENT"),
            lambda item: item["trace"][-1].update(kind="TRANSFORM"),
            lambda item: item["trace"][-1].update(line=1),
            lambda item: item["trace"][0].update(path="unknown.py"),
            lambda item: item["trace"][0].update(line=100_000),
            lambda item: item["trace"][0].update(line=True),
            lambda item: item["trace"][0].update(code="private source text"),
            lambda item: item.update(source_kind="ATTACKER_DEFINED_SOURCE"),
            lambda item: item.update(sink_kind="HTTP_URL"),
            lambda item: item.update(potential_severity="confirmed-critical"),
            lambda item: item.update(cwe="CWE-000"),
            lambda item: item.update(confidence="PROVEN_EXPLOIT"),
            lambda item: item.update(raw_code="private source text"),
        )
        for index, mutation in enumerate(mutations):
            report = copy.deepcopy(outcome.report)
            mutation(report["findings"][0])
            self.rewrite(evidence, report)
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_code_evidence(evidence)

    def test_invalid_inventory_and_counters_rejected_after_rehashing(self):
        outcome, _, evidence = self.scan({"worker.py": POSITIVE})
        mutations = (
            lambda report: report["coverage"]["input_files"][0].update(bytes=True),
            lambda report: report["coverage"]["input_files"][0].update(lines=0),
            lambda report: report["coverage"]["input_files"][0].update(lines=1_000_000),
            lambda report: report["coverage"]["input_files"][0].update(path="worker.py"),
            lambda report: report["coverage"]["input_files"][0].update(source_path_sha256="0"),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(files_selected=0),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(source_bytes=0),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(files_parsed=2),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(ast_nodes=0),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(ast_nodes=60_001),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(eval_steps=120_001),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(sinks_considered=0),
            lambda report: report["coverage"]["python_analysis"]["counters"].update(secret_value=123),
            lambda report: report["coverage"]["python_analysis"]["counters"].clear(),
            lambda report: report["coverage"].update(selection_mode="all-code-proven-safe"),
            lambda report: report["coverage"]["file_limits"].update(files=True),
            lambda report: report["qualification"].update(complete_input=1),
            lambda report: report["qualification"].update(confirmed_vulnerabilities=False),
            lambda report: report["summary"].update(files_inspected=True),
            lambda report: report.update(raw_source="private source text"),
        )
        for index, mutation in enumerate(mutations):
            report = copy.deepcopy(outcome.report)
            mutation(report)
            self.rewrite(evidence, report)
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_code_evidence(evidence)

    def test_duplicate_json_keys_in_manifest_are_rejected(self):
        _, _, evidence = self.scan({"worker.py": POSITIVE})
        path = evidence / MANIFEST_NAME
        raw = path.read_text()
        path.write_text('{"state":"COMPLETE",' + raw.lstrip()[1:])
        with self.assertRaises(ValueError):
            verify_code_evidence(evidence)

    def test_markdown_tamper_is_rejected_with_updated_outer_hash(self):
        _, _, evidence = self.scan({"worker.py": POSITIVE})
        raw = (evidence / MARKDOWN_NAME).read_bytes() + b"Confirmed vulnerability.\n"
        (evidence / MARKDOWN_NAME).write_bytes(raw)
        manifest = json.loads((evidence / MANIFEST_NAME).read_text())
        manifest["files"][MARKDOWN_NAME] = {"bytes": len(raw), "sha256": _sha(raw)}
        (evidence / MANIFEST_NAME).write_bytes(_json(manifest))
        with self.assertRaises(ValueError):
            verify_code_evidence(evidence)

    def test_evidence_symlink_is_rejected(self):
        _, _, evidence = self.scan({"worker.py": POSITIVE})
        source = evidence / REPORT_NAME
        destination = evidence.parent / "outside-report.json"
        source.rename(destination)
        source.symlink_to(destination)
        with self.assertRaises(ValueError):
            verify_code_evidence(evidence)

    def test_cli_scan_and_verify(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        output = io.StringIO()
        with redirect_stdout(output):
            result = main(["scan-code", "--root", str(root), "--output-dir", str(evidence),
                           "--file", "worker.py"])
            verified = main(["verify-code", "--evidence-dir", str(evidence)])
        self.assertEqual(result, 1)
        self.assertEqual(verified, 0)
        self.assertIn("REVIEW_REQUIRED", output.getvalue())
        self.assertIn("Internal consistency only", output.getvalue())

    def test_source_reanalysis_matches_explicit_snapshot_and_cleans_temporary_output(self):
        outcome, root, evidence = self.scan({"worker.py": POSITIVE})
        before = sorted(item.name for item in root.parent.iterdir())
        with (patch.object(subprocess, "Popen", side_effect=AssertionError("target execution")),
              patch.object(socket, "socket", side_effect=AssertionError("network"))):
            bound = verify_code_source(evidence, root, files=["worker.py"])
        self.assertEqual(bound, outcome.report)
        self.assertEqual(sorted(item.name for item in root.parent.iterdir()), before)

    def test_source_reanalysis_matches_discovery_snapshot(self):
        root, evidence = self.workspace({"worker.py": POSITIVE, "readme.txt": "out of scope"})
        outcome = scan_code(root, evidence)
        self.assertEqual(verify_code_source(evidence, root), outcome.report)

    def test_source_reanalysis_rejects_source_change_and_cleans_temporary_output(self):
        _, root, evidence = self.scan({"worker.py": POSITIVE})
        (root / "worker.py").write_text("import os\nos.system('printf safe')\n")
        before = sorted(item.name for item in root.parent.iterdir())
        with self.assertRaisesRegex(ValueError, "source reanalysis failed"):
            verify_code_source(evidence, root, files=["worker.py"])
        self.assertEqual(sorted(item.name for item in root.parent.iterdir()), before)

    def test_source_reanalysis_rejects_different_explicit_selection(self):
        _, root, evidence = self.scan({"worker.py": POSITIVE})
        (root / "other.py").write_text(POSITIVE)
        with self.assertRaises(ValueError):
            verify_code_source(evidence, root, files=["other.py"])

    def test_source_reanalysis_requires_same_selection_mode(self):
        _, root, evidence = self.scan({"worker.py": POSITIVE})
        with self.assertRaises(ValueError):
            verify_code_source(evidence, root)
        discovered = root.parent / "discovered"
        scan_code(root, discovered)
        with self.assertRaises(ValueError):
            verify_code_source(discovered, root, files=["worker.py"])

    def test_source_reanalysis_rejects_internally_consistent_forged_sink_line(self):
        outcome, root, evidence = self.scan({"worker.py": POSITIVE})
        report = copy.deepcopy(outcome.report)
        report["findings"][0]["line"] = 1
        report["findings"][0]["trace"][-1]["line"] = 1
        self.rewrite(evidence, report)
        self.assertEqual(verify_code_evidence(evidence), report)
        with self.assertRaises(ValueError):
            verify_code_source(evidence, root, files=["worker.py"])

    def test_source_reanalysis_preserves_reproducible_analysis_gaps(self):
        outcome, root, evidence = self.scan({"broken.py": "def invalid(:\n", "worker.py": POSITIVE})
        self.assertEqual(outcome.report["errors"], [])
        self.assertTrue(outcome.report["coverage"]["python_analysis"]["issues"])
        self.assertEqual(verify_code_source(evidence, root, files=["broken.py", "worker.py"]), outcome.report)

    def test_source_reanalysis_does_not_bind_unsaved_failed_selections(self):
        root, evidence = self.workspace({"worker.py": POSITIVE})
        outcome = scan_code(root, evidence, files=["missing.py", "worker.py"])
        self.assertEqual(verify_code_evidence(evidence), outcome.report)
        with self.assertRaises(ValueError):
            verify_code_source(evidence, root, files=["another-missing.py", "worker.py"])

    def test_cli_source_reanalysis_has_distinct_mode_and_no_source_disclosure(self):
        _, root, evidence = self.scan({"private_worker_8AC7.py": POSITIVE})
        output = io.StringIO()
        with redirect_stdout(output):
            verified = main(["verify-code", "--evidence-dir", str(evidence),
                             "--root", str(root), "--file", "private_worker_8AC7.py"])
        self.assertEqual(verified, 0)
        self.assertIn("SOURCE_REANALYZED", output.getvalue())
        self.assertIn("runtime exploitability are unverified", output.getvalue())
        self.assertNotIn("private_worker_8AC7", output.getvalue())
        self.assertNotIn(str(root), output.getvalue())

    def test_cli_file_selection_requires_source_root(self):
        _, _, evidence = self.scan({"worker.py": POSITIVE})
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = main(["verify-code", "--evidence-dir", str(evidence), "--file", "worker.py"])
        self.assertNotEqual(result, 0)
        self.assertIn("requires --root", output.getvalue())


if __name__ == "__main__":
    unittest.main()
