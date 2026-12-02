"""Qualify bounded security flows on frozen source-only controls.

Fixture source is read as data. Neither inspected projects nor their imports are
executed. The external evaluation records misses and false positives explicitly.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import socket
import sys
import tempfile
from pathlib import Path

from wolftrap.code_scan import scan_code, verify_code_evidence, verify_code_source
from wolftrap.effect_scan import scan_effects, verify_effect_evidence
from wolftrap.report import write_json_report
from wolftrap.revision import capture_source_revision, repository_root
from wolftrap.test_runner import run_tests
from wolftrap.public_guard import MAX_REPORTS, GuardScan, scan_reports, scan_source


# This remains a scored false positive in the frozen external specification.
# The acceptance gate permits only this documented conservative limitation;
# every required flow and every other safe proposition must hold.
KNOWN_EXTERNAL_FALSE_POSITIVES = frozenset({
    ("command_injection.py", 80, "WT-CODE-001"),
})


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evaluate_authored(output: Path) -> dict:
    repo = repository_root()
    specification = repo / "docs/security-dataflow/AUTHORED-CONTROLS.json"
    specification_hash = _sha(specification)
    spec = json.loads(specification.read_text())
    summaries = []
    with tempfile.TemporaryDirectory(prefix="wolftrap-security-controls-") as temporary:
        for case in spec["cases"]:
            source = Path(temporary) / case["id"]
            source.mkdir()
            for relative, content in case["sources"].items():
                path = source / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            target = output / "authored" / case["id"]
            outcome = scan_code(source, target, files=list(case["sources"]))
            if verify_code_evidence(target) != outcome.report:
                raise ValueError("authored evidence failed internal verification")
            if verify_code_source(target, source, files=list(case["sources"])) != outcome.report:
                raise ValueError("authored evidence failed source reanalysis")
            actual = sorted({finding["rule_id"] for finding in outcome.report["findings"]})
            required_status_met = (not case["required_inconclusive"] or outcome.exit_code == 2)
            baseline_dir = output / "baseline" / case["id"]
            baseline = scan_effects(source, baseline_dir, files=list(case["sources"]))
            if verify_effect_evidence(baseline_dir) != baseline.report:
                raise ValueError("baseline evidence failed internal verification")
            summaries.append({
                "id": case["id"], "expected_rules": case["expected_rules"],
                "actual_rules": actual, "status": outcome.report["qualification"]["status"],
                "issue_reasons": sorted({item["reason"] for item in outcome.report["coverage"]["python_analysis"]["issues"]}),
                "baseline_effect_rules": sorted({item["rule_id"] for item in baseline.report["findings"]}),
                "baseline_effect_status": baseline.report["qualification"]["status"],
                "passed": actual == case["expected_rules"] and required_status_met,
            })
    if _sha(specification) != specification_hash:
        raise ValueError("authored control specification changed")
    return {"specification_sha256": specification_hash, "cases": summaries,
            "passed": sum(item["passed"] for item in summaries), "total": len(summaries)}


def evaluate_external(output: Path) -> dict:
    repo = repository_root()
    specification = repo / "docs/security-dataflow/EXTERNAL-CONTROLS.json"
    specification_hash = _sha(specification)
    spec = json.loads(specification.read_text())
    source = repo / "tests/fixtures/security_dataflow/codeql"
    results = []
    for case in spec["files"]:
        path = source / case["name"]
        if _sha(path) != case["sha256"] or path.stat().st_size != case["bytes"]:
            raise ValueError("external fixture differs from frozen source")
        target = output / "external" / path.stem
        outcome = scan_code(source, target, files=[case["name"]])
        if verify_code_evidence(target) != outcome.report:
            raise ValueError("external evidence failed internal verification")
        if verify_code_source(target, source, files=[case["name"]]) != outcome.report:
            raise ValueError("external evidence failed source reanalysis")
        observed = {(item["line"], item["rule_id"]) for item in outcome.report["findings"]}
        required = [{**label, "detected": (label["line"], label["rule_id"]) in observed}
                    for label in case["required"]]
        safe = [{**label, "false_positive": (label["line"], label["rule_id"]) in observed}
                for label in case["safe"]]
        scored = {(item["line"], item["rule_id"]) for item in required + safe}
        results.append({
            "file": case["name"], "source_sha256": case["sha256"],
            "status": outcome.report["qualification"]["status"],
            "required": required, "safe": safe,
            "unscored_candidates": [{"line": line, "rule_id": rule}
                                    for line, rule in sorted(observed - scored)],
            "issue_reasons": sorted({item["reason"] for item in outcome.report["coverage"]["python_analysis"]["issues"]}),
        })
    if _sha(specification) != specification_hash:
        raise ValueError("external control specification changed")
    return {
        "specification_sha256": specification_hash, "upstream": spec["upstream"],
        "required_detected": sum(item["detected"] for case in results for item in case["required"]),
        "required_total": sum(len(case["required"]) for case in results),
        "safe_false_positives": sum(item["false_positive"] for case in results for item in case["safe"]),
        "safe_total": sum(len(case["safe"]) for case in results), "files": results,
        "limitations": spec["interpretation"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--parent-netns")
    arguments = parser.parse_args()
    repo = repository_root()
    os.chdir(repo)
    sys.path.insert(0, str(repo))
    source = capture_source_revision(repo)
    if source.dirty or source.commit_sha != arguments.expected_head:
        raise ValueError("qualification requires the clean expected source commit")
    offline = False
    if arguments.parent_netns:
        if (os.readlink("/proc/self/ns/net") == arguments.parent_netns
                or {name for _, name in socket.if_nameindex()} != {"lo"}):
            raise ValueError("network namespace is not isolated")
        offline = True
    output = arguments.output_dir.resolve()
    if output.is_relative_to(repo):
        raise ValueError("qualification evidence must be outside the checkout")
    output.mkdir(mode=0o700)
    tests, successful = run_tests(verbosity=1)
    write_json_report(tests, output / "unit-tests.json")
    if (not successful or tests["tests_run"] < 507 or tests["skipped"]
            or tests["expected_failures"] or tests["source_revision"] != source.to_dict()):
        raise ValueError("source-bound regression suite did not qualify")
    authored = evaluate_authored(output)
    external = evaluate_external(output)
    write_json_report(authored, output / "authored-controls.json")
    write_json_report(external, output / "external-controls.json")
    if capture_source_revision(repo) != source:
        raise ValueError("source changed during qualification")
    index = {}
    for path in sorted(output.rglob("*")):
        if path.is_symlink():
            raise ValueError("qualification evidence contains a symlink")
        if path.is_file():
            index[path.relative_to(output).as_posix()] = {
                "bytes": path.stat().st_size, "sha256": _sha(path)}
    all_authored = authored["passed"] == authored["total"]
    external_complete = (external["required_detected"] == external["required_total"]
                         and external["safe_false_positives"] == 0)
    actual_false_positives = {(case["file"], item["line"], item["rule_id"])
                             for case in external["files"] for item in case["safe"]
                             if item["false_positive"]}
    external_gate_passed = (external["required_detected"] == external["required_total"]
                            and actual_false_positives <= KNOWN_EXTERNAL_FALSE_POSITIVES)
    write_json_report({
        "schema": "wolftrap.security-dataflow.qualification/v1", "state": "COMPLETE",
        "status": "EXERCISED_CONTROLS_PASSED" if all_authored and external_complete else "LIMITATIONS_OBSERVED",
        "source_revision": source.to_dict(), "tests_run": tests["tests_run"],
        "environment": {"python": platform.python_version(), "os": platform.system(),
                        "network_namespace_verified": offline},
        "authored": authored, "external": external, "files": index,
        "acceptance": {
            "passed": all_authored and external_gate_passed,
            "all_authored_controls": all_authored,
            "all_external_required_flows": external["required_detected"] == external["required_total"],
            "no_unexpected_external_false_positive": actual_false_positives <= KNOWN_EXTERNAL_FALSE_POSITIVES,
            "known_conservative_false_positive_allowance": [
                {"file": name, "line": line, "rule_id": rule}
                for name, line, rule in sorted(KNOWN_EXTERNAL_FALSE_POSITIVES)],
        },
        "limitations": [
            "Finite authored and upstream fixtures; no representative production accuracy estimate.",
            "No inspected source execution, live exploitation or model API calls.",
            "Legacy effect rules target different patterns; this is added coverage, not a head-to-head accuracy ranking.",
            "Unsigned hashes verify internal consistency, not producer authenticity or production qualification.",
        ],
    }, output / "qualification.json")
    # Screen every published artifact in batches within the guard's existing
    # per-call resource bound. Aggregate all decisions; no report is skipped.
    publication = GuardScan()
    scan_source(repo, source.commit_sha, publication, workflow_dependencies=True)
    reports = sorted([*index, "qualification.json"])
    for start in range(0, len(reports), MAX_REPORTS):
        scan_reports(output, reports[start:start + MAX_REPORTS], publication)
    print(json.dumps(publication.result(True), sort_keys=True))
    if publication.signals or publication.unknown or publication.report_entries != len(reports):
        raise ValueError("source or qualification evidence did not pass publication screening")
    # The named limitation remains visible; new misses/false alarms fail CI.
    return 0 if all_authored and external_gate_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
