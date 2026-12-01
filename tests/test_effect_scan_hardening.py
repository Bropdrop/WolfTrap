"""Independent integration controls for static authority scanning and evidence."""

from __future__ import annotations

import hashlib
import copy
import json
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wolftrap.effect_scan import (
    LEGACY_SCHEMA, MANIFEST_NAME, REPORT_NAME, SARIF_NAME, SCHEMA,
    _render, scan_effects, verify_effect_evidence,
)


class EffectHardeningIntegrationTests(unittest.TestCase):
    def rewrite_report(self, evidence, report):
        """Rehash adversarial records so verification must inspect semantics."""
        from wolftrap.agent_scan import _json
        for finding in report["findings"]:
            identity = {key: value for key, value in finding.items() if key != "id"}
            finding["id"] = "WT-EFFECT-" + hashlib.sha256(_json(identity)).hexdigest()[:20].upper()
        manifest = json.loads((evidence / MANIFEST_NAME).read_text())
        manifest["qualification_status"] = report["qualification"]["status"]
        for name, data in _render(report).items():
            (evidence / name).write_bytes(data)
            manifest["files"][name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        (evidence / MANIFEST_NAME).write_text(json.dumps(manifest))

    def scan(self, sources):
        temporary = tempfile.TemporaryDirectory(prefix="wolftrap-static-controls-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "source"
        root.mkdir()
        for name, source in sources.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source)
        evidence = root.parent / "evidence"
        result = scan_effects(root, evidence, files=list(sources))
        self.assertEqual(verify_effect_evidence(evidence), result.report)
        return result, evidence, root

    def test_original_four_launch_shapes_are_no_longer_clean(self):
        cases = (
            {"launch.py": "import subprocess\nsubprocess.run(['agent', '--yolo'])\n"},
            {"launch.py": "import asyncio\nasync def launch():\n    await asyncio.create_subprocess_exec('agent', '--yolo')\n"},
            {"args.py": "def command():\n    return ['agent', '--yolo']\n",
             "launch.py": "import subprocess\nfrom args import command\nsubprocess.run(command())\n"},
            {"args.py": "def command():\n    return ['agent', '--yolo']\n",
             "launch.py": "import asyncio\nfrom args import command\nasync def launch():\n    await asyncio.create_subprocess_exec(*command())\n"},
        )
        for sources in cases:
            with self.subTest(files=list(sources), launch=sources["launch.py"].splitlines()[0]):
                result, _, _ = self.scan(sources)
                self.assertNotEqual(result.exit_code, 0)
                self.assertIn("WT-EFFECT-001", {x["rule_id"] for x in result.report["findings"]})
                self.assertEqual(result.report["schema"], SCHEMA)
                self.assertEqual(result.report["qualification"]["confirmed_vulnerabilities"], 0)

    def test_explicit_safe_command_does_not_inherit_documentation_flag(self):
        result, _, _ = self.scan({"worker.py": (
            "import asyncio\n"
            "documentation = '--dangerously-skip-permissions'\n"
            "async def run():\n"
            "    await asyncio.create_subprocess_exec('agent', '--safe')\n")})
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.report["findings"], [])

    def test_related_source_locations_are_aliased_and_no_code_runs(self):
        marker = "SYNTHETIC_UNPUBLISHED_LITERAL_6D43F"
        canary_dir = tempfile.TemporaryDirectory(prefix="wolftrap-no-execution-")
        self.addCleanup(canary_dir.cleanup)
        canary = Path(canary_dir.name) / "must-not-exist"
        sources = {
            "builder_6D43F.py": (f"open({str(canary)!r}, 'w').write({marker!r})\n"
                                  "def command():\n    return ['agent', '--yolo']\n"),
            "worker_6D43F.py": ("import asyncio\nfrom builder_6D43F import command\n"
                                 "async def launch():\n    await asyncio.create_subprocess_exec(*command())\n"),
        }
        with (patch.object(subprocess, "Popen", side_effect=AssertionError("target execution")),
              patch.object(socket, "socket", side_effect=AssertionError("network")),
              patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS"))):
            result, evidence, root = self.scan(sources)
        self.assertFalse(canary.exists(), "scanner executed the inspected source")
        self.assertNotEqual(result.exit_code, 0)
        for path in evidence.iterdir():
            data = path.read_text()
            for secret in (marker, "builder_6D43F", "worker_6D43F", str(root), str(canary)):
                self.assertNotIn(secret, data)
        sarif = json.loads((evidence / SARIF_NAME).read_text())
        self.assertTrue(sarif["runs"][0]["results"])
        for finding in result.report["findings"]:
            self.assertTrue(finding["path"].startswith("source-"))
            for related in finding.get("related_locations", []):
                self.assertTrue(related["path"].startswith("source-"))

    def test_invalid_python_preserves_other_evidence_and_stays_inconclusive(self):
        result, _, _ = self.scan({
            "a_broken.py": "def invalid(:\n",
            "b_worker.py": "import asyncio\nasync def run():\n    await asyncio.create_subprocess_exec('agent', '--yolo')\n",
        })
        self.assertEqual(result.exit_code, 2)
        self.assertIn("WT-EFFECT-001", {x["rule_id"] for x in result.report["findings"]})
        self.assertTrue(result.report["errors"])

    def test_sender_and_network_defaults_are_separate_review_signals(self):
        result, _, _ = self.scan({"settings.py": (
            "class Settings:\n    host = '0.0.0.0'\n    proxy_auth_enabled = False\n"
            "def receive(user_id, allowed_user_id):\n"
            "    if allowed_user_id and user_id != allowed_user_id:\n        return None\n"
            "    return {'accepted': True}\n")})
        self.assertEqual(result.exit_code, 1)
        self.assertTrue({"WT-EFFECT-014", "WT-EFFECT-015"} <= {x["rule_id"] for x in result.report["findings"]})

    def test_original_v1_fixture_remains_verifiable(self):
        fixture = Path(__file__).parent / "fixtures" / "effect_evidence_v1"
        report = verify_effect_evidence(fixture)
        self.assertEqual(report["schema"], LEGACY_SCHEMA)
        self.assertEqual(report["summary"]["findings"], 1)
        self.assertEqual(report["findings"][0]["title"], "Agent launched with an unrestricted execution flag")

    def test_manifest_cannot_mislabel_v2_report_as_v1(self):
        _, evidence, _ = self.scan({"worker.py": "import subprocess\nsubprocess.run(['agent','--yolo'])"})
        manifest = json.loads((evidence / MANIFEST_NAME).read_text())
        manifest["schema"] = "wolftrap.stage5.2.effect-manifest/v1"
        (evidence / MANIFEST_NAME).write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):
            verify_effect_evidence(evidence)

    def test_forged_related_location_rejected_even_with_consistent_artifact_hashes(self):
        result, evidence, _ = self.scan({"worker.py": "import subprocess\nsubprocess.run(['agent','--yolo'])"})
        report = result.report
        report["findings"][0]["related_locations"] = [{"path": "unread-source.py", "line": 1}]
        finding = report["findings"][0]
        identity = {key: value for key, value in finding.items() if key != "id"}
        from wolftrap.agent_scan import _json
        finding["id"] = "WT-EFFECT-" + hashlib.sha256(_json(identity)).hexdigest()[:20].upper()
        rendered = _render(report)
        manifest = json.loads((evidence / MANIFEST_NAME).read_text())
        for name, data in rendered.items():
            (evidence / name).write_bytes(data)
            manifest["files"][name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        (evidence / MANIFEST_NAME).write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):
            verify_effect_evidence(evidence)

    def test_python_issue_cannot_be_relabelled_as_complete_even_after_rehashing(self):
        result, evidence, _ = self.scan({"broken.py": "def broken pass\n"})
        self.assertTrue(result.report["coverage"]["python_analysis"]["issues"])
        for errors in ([], ["input unavailable, unsafe, unsupported, changed, or outside bounds"]):
            report = copy.deepcopy(result.report)
            report["errors"] = errors
            report["summary"]["errors"] = len(errors)
            report["qualification"]["status"] = "INCONCLUSIVE" if errors else "NO_PATTERN_MATCH"
            report["qualification"]["complete_input"] = not errors
            self.rewrite_report(evidence, report)
            with self.subTest(errors=errors), self.assertRaises(ValueError):
                verify_effect_evidence(evidence)

    def test_python_counts_must_match_available_inventory(self):
        result, evidence, _ = self.scan({"ordinary.py": "pass\n"})
        mutations = (
            lambda analysis: analysis.update(files_selected=0),
            lambda analysis: analysis["counters"].update(files_selected=0),
            lambda analysis: analysis["counters"].update(files_parsed=2),
            lambda analysis: analysis["counters"].update(source_bytes=0),
            lambda analysis: analysis["counters"].update(source_bytes=999999),
            lambda analysis: analysis["counters"].clear(),
        )
        for index, mutate in enumerate(mutations):
            report = copy.deepcopy(result.report)
            mutate(report["coverage"]["python_analysis"])
            self.rewrite_report(evidence, report)
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_effect_evidence(evidence)

    def test_early_partial_read_preserves_verifiable_inconclusive_evidence(self):
        for invalid_bytes in (None, b"\xff"):
            temporary = tempfile.TemporaryDirectory(prefix="wolftrap-partial-input-")
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name) / "source"
            root.mkdir()
            (root / "a_readable.py").write_text("pass\n")
            if invalid_bytes is not None:
                (root / "b_unavailable.py").write_bytes(invalid_bytes)
            evidence = root.parent / "evidence"
            result = scan_effects(root, evidence, files=["a_readable.py", "b_unavailable.py"])
            with self.subTest(invalid_bytes=invalid_bytes):
                self.assertEqual(result.exit_code, 2)
                self.assertEqual(result.report["coverage"]["python_analysis"]["counters"], {})
                self.assertEqual(verify_effect_evidence(evidence), result.report)

    def test_related_locations_reject_duplicates_impossible_lines_and_overflow(self):
        result, evidence, _ = self.scan({"worker.py": "import subprocess\nsubprocess.run(['agent','--yolo'])\n" + "\n" * 160})
        finding = result.report["findings"][0]
        alias = finding["path"]
        from wolftrap.python_launch_analysis import MAX_RELATED_LOCATIONS
        cases = (
            [{"path": alias, "line": 2}, {"path": alias, "line": 2}],
            [{"path": alias, "line": 3}, {"path": alias, "line": 2}],
            [{"path": alias, "line": True}],
            [{"path": alias, "line": 999999}],
            [{"path": alias, "line": line} for line in range(1, MAX_RELATED_LOCATIONS + 2)],
        )
        for related in cases:
            report = copy.deepcopy(result.report)
            report["findings"][0]["related_locations"] = related
            self.rewrite_report(evidence, report)
            with self.subTest(count=len(related)), self.assertRaises(ValueError):
                verify_effect_evidence(evidence)

    def test_many_flag_origins_produce_bounded_verifiable_incomplete_evidence(self):
        from wolftrap.python_launch_analysis import MAX_RELATED_LOCATIONS
        source = "import subprocess\nargs=['agent',\n" + "'--yolo',\n" * 257 + "]\nsubprocess.run(args)\n"
        result, _, _ = self.scan({"launch.py": source})
        self.assertEqual(result.exit_code, 2)
        self.assertIn("RELATED_LOCATION_LIMIT", {
            item["code"] for item in result.report["coverage"]["python_analysis"]["issues"]})
        self.assertTrue(all(len(finding.get("related_locations", [])) <= MAX_RELATED_LOCATIONS
                            for finding in result.report["findings"]))

    def test_v1_does_not_accept_v2_related_location_extension(self):
        fixture = Path(__file__).parent / "fixtures" / "effect_evidence_v1"
        original = verify_effect_evidence(fixture)
        temporary = tempfile.TemporaryDirectory(prefix="wolftrap-v1-injection-")
        self.addCleanup(temporary.cleanup)
        evidence = Path(temporary.name)
        (evidence / MANIFEST_NAME).write_bytes((fixture / MANIFEST_NAME).read_bytes())
        report = copy.deepcopy(original)
        report["findings"][0]["related_locations"] = [{"path": "private/original.py", "line": 1}]
        self.rewrite_report(evidence, report)
        with self.assertRaises(ValueError):
            verify_effect_evidence(evidence)

    def test_v2_error_text_cannot_carry_unaliased_paths(self):
        result, evidence, _ = self.scan({"ordinary.py": "pass\n"})
        report = copy.deepcopy(result.report)
        report["errors"] = ["failure at /private/unaliased.py"]
        report["summary"]["errors"] = 1
        report["qualification"].update(status="INCONCLUSIVE", complete_input=False)
        self.rewrite_report(evidence, report)
        with self.assertRaises(ValueError):
            verify_effect_evidence(evidence)


if __name__ == "__main__":
    unittest.main()
