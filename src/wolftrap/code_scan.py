"""Bounded Python source-to-sink inspection with closed, source-free evidence.

The inspected repository is data, never executable input. Evidence verification
checks the saved schema, internal hashes and deterministic rendering; it does not
authenticate a producer, re-read source, or establish exploitability.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .agent_scan import (
    EXCLUDED_DIRECTORIES, MAX_DEPTH, MAX_ENTRIES, MAX_FILE_BYTES, MAX_FILES,
    MAX_FINDINGS, MAX_TOTAL_BYTES, _discover, _json, _open_directory,
    _output_directory, _publish, _read_file, _selected_file, _sha,
)
from .python_security_analysis import (
    COUNTER_NAMES, ISSUE_CODES, LIMITS, RULES, SINK_KINDS, SOURCE_KINDS,
    TRACE_KINDS, analyze_python_security,
)

SCHEMA = "wolftrap.code-scan/v1"
MANIFEST_SCHEMA = "wolftrap.code-manifest/v1"
REPORT_NAME = "code-scan.json"
MARKDOWN_NAME = "code-scan.md"
SARIF_NAME = "code-scan.sarif"
MANIFEST_NAME = "code-scan.manifest.json"
MAX_TRACE_LOCATIONS = 64
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
SUFFIXES = (".py",)
INPUT_ERRORS = frozenset({
    "INPUT_UNAVAILABLE", "INPUT_SELECTION_INVALID", "DISCOVERY_INCOMPLETE",
    "INPUT_CHANGED", "TOTAL_BYTE_LIMIT", "NO_SUPPORTED_SOURCE",
    "ANALYSIS_UNAVAILABLE",
})
RULE_SINKS = {
    "WT-CODE-001": "SHELL_COMMAND", "WT-CODE-002": "DYNAMIC_CODE",
    "WT-CODE-003": "SQL_QUERY", "WT-CODE-004": "HTTP_URL",
    "WT-CODE-005": "UNSAFE_DESERIALIZATION",
}
FILE_LIMITS = {
    "files": MAX_FILES, "file_bytes": MAX_FILE_BYTES, "total_bytes": MAX_TOTAL_BYTES,
    "entries": MAX_ENTRIES, "depth": MAX_DEPTH,
}
LIMITATIONS = [
    "Only the selected Python snapshot and the documented source, transform and sink models are analyzed.",
    "A source-to-sink trace is a possible static flow, not proof that a route is reachable or exploitable.",
    "Potential severity describes possible impact; every finding remains conditional and requires review.",
    "Unknown transformations, unsupported semantics and exhausted limits are coverage gaps, not evidence of safety.",
    "External policy, authentication, network reachability and runtime isolation are not established by this scan.",
    "No pattern match is not a security certification; unsupported languages and patterns can contain flaws.",
    "Double collection detects ordinary source changes but does not create an atomic filesystem snapshot.",
    "Evidence verification checks internal consistency, not producer authenticity, original source or exploitability.",
    "Path hashes conceal names but can be guessed; source text, credential values and original paths are omitted.",
]


@dataclass(frozen=True)
class CodeScanOutcome:
    report: dict[str, Any]
    exit_code: int


def _location(item: dict[str, Any]) -> dict[str, Any]:
    return {"physicalLocation": {
        "artifactLocation": {"uri": item["path"]},
        "region": {"startLine": item["line"]},
    }}


def _render(report: dict[str, Any]) -> dict[str, bytes]:
    lines = [
        "# WolfTrap Python security dataflow inspection", "",
        "Status: " + report["qualification"]["status"], "",
        "Conditional source-to-sink evidence. No vulnerability or exploit confirmed.",
        "Potential severity is impact priority, not verified exploit severity.",
        "Locations use SHA-256 path aliases; source text and original names are omitted.", "",
    ]
    for finding in report["findings"]:
        lines.extend([
            "## " + finding["rule_id"] + ": " + finding["title"], "",
            "Potential impact: " + finding["potential_severity"] + "; " + finding["cwe"] + ".",
            "Source: " + finding["source_kind"] + "; sink: " + finding["sink_kind"] + ".", "",
        ])
        for index, location in enumerate(finding["trace"], 1):
            lines.append(f"{index}. {location['kind']} at {location['path']}:{location['line']}")
        lines.append("")
    if report["errors"] or report["coverage"]["python_analysis"]["issues"]:
        lines.extend(["## Coverage gaps", ""])
        for error in report["errors"]:
            lines.append("- " + error)
        for issue in report["coverage"]["python_analysis"]["issues"]:
            lines.append(f"- {issue['reason']} at {issue['path']}:{issue['line']}")
        lines.append("")
    lines.extend(["## Limits", ""] + ["- " + item for item in LIMITATIONS] + [""])
    results = []
    for finding in report["findings"]:
        results.append({
            "ruleId": finding["rule_id"], "level": "warning",
            "message": {"text": finding["title"] + ". Conditional source-to-sink review required."},
            "locations": [_location(finding)],
            "codeFlows": [{"threadFlows": [{"locations": [
                {"location": {**_location(item), "message": {"text": item["kind"]}},
                 "executionOrder": index + 1}
                for index, item in enumerate(finding["trace"])
            ]}]}],
            "partialFingerprints": {"wolftrap-code/v1": finding["id"]},
            "properties": {key: finding[key] for key in (
                "classification", "confidence", "potential_severity", "cwe",
                "source_kind", "sink_kind")},
        })
    sarif = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "WolfTrap scan-code", "rules": [
            {"id": rule, "shortDescription": {"text": metadata["title"]},
             "properties": {"tags": [metadata["cwe"]],
                            "potential_severity": metadata["potential_severity"]}}
            for rule, metadata in sorted(RULES.items())
        ]}},
        "invocations": [{"executionSuccessful": report["qualification"]["complete_input"]}],
        "results": results,
    }]}
    return {REPORT_NAME: _json(report),
            MARKDOWN_NAME: ("\n".join(lines) + "\n").encode("utf-8"),
            SARIF_NAME: _json(sarif)}


def _alias(relative: str) -> str:
    return "source-" + _sha(relative.encode("utf-8", errors="surrogatepass")) + ".py"


def _line_count(source: str) -> int:
    return source.replace("\r\n", "\n").replace("\r", "\n").count("\n") + 1


def scan_code(root: str | Path, output_dir: str | Path, *,
              files: Sequence[str] | None = None) -> CodeScanOutcome:
    """Read a bounded Python snapshot and write conditional static-flow evidence."""
    source = Path(root)
    output = _output_directory(source, Path(output_dir))
    try:
        _publish(output, MANIFEST_NAME, _json({"state": "INCOMPLETE"}))
        texts: dict[str, str] = {}
        inventory: list[dict[str, Any]] = []
        errors: set[str] = set()
        selections: list[str] = []
        entries = ignored = 0
        descriptor: int | None = None
        try:
            descriptor = _open_directory(source)
            if files is None:
                try:
                    selections, entries, ignored = _discover(descriptor, suffixes=SUFFIXES)
                except (OSError, ValueError):
                    errors.add("DISCOVERY_INCOMPLETE")
            elif (isinstance(files, (str, bytes)) or not 1 <= len(files) <= MAX_FILES
                  or any(type(item) is not str for item in files)):
                errors.add("INPUT_SELECTION_INVALID")
            else:
                # Use a single canonical root-relative spelling for file identities.
                selections = sorted(set(Path(item).as_posix() for item in files))
            total = 0
            for relative in selections:
                try:
                    raw = _selected_file(descriptor, relative, suffixes=SUFFIXES)
                    if total + len(raw) > MAX_TOTAL_BYTES:
                        errors.add("TOTAL_BYTE_LIMIT")
                        continue
                    text = raw.decode("utf-8", errors="strict")
                    alias = _alias(relative)
                    total += len(raw)
                    texts[relative] = text
                    inventory.append({
                        "path": alias, "source_path_sha256": alias[7:-3],
                        "sha256": _sha(raw), "bytes": len(raw), "lines": _line_count(text),
                    })
                except (OSError, ValueError, UnicodeError):
                    # No exception text or rejected path is copied to public evidence.
                    errors.add("INPUT_UNAVAILABLE")
            if files is None and "DISCOVERY_INCOMPLETE" not in errors:
                try:
                    if _discover(descriptor, suffixes=SUFFIXES) != (selections, entries, ignored):
                        errors.add("INPUT_CHANGED")
                except (OSError, ValueError):
                    errors.add("INPUT_CHANGED")
            by_path = {item["path"]: item for item in inventory}
            for relative in texts:
                try:
                    if _sha(_selected_file(descriptor, relative, suffixes=SUFFIXES)) != by_path[_alias(relative)]["sha256"]:
                        errors.add("INPUT_CHANGED")
                except (OSError, ValueError):
                    errors.add("INPUT_CHANGED")
            current_root = _open_directory(source)
            try:
                initial, current = os.fstat(descriptor), os.fstat(current_root)
                if (initial.st_dev, initial.st_ino) != (current.st_dev, current.st_ino):
                    errors.add("INPUT_CHANGED")
            finally:
                os.close(current_root)
        except (OSError, ValueError, TypeError):
            errors.add("INPUT_UNAVAILABLE")
        finally:
            if descriptor is not None:
                os.close(descriptor)
        if not texts:
            errors.add("NO_SUPPORTED_SOURCE")
        inventory.sort(key=lambda item: item["path"])
        findings: list[dict[str, Any]] = []
        issues: list[dict[str, Any]] = []
        counters: dict[str, int] = {}
        try:
            analysis = analyze_python_security(texts)
            counters = dict(analysis.counters)
            for raw in analysis.findings:
                finding = {**raw, "path": _alias(raw["path"]),
                           "trace": [{**location, "path": _alias(location["path"])}
                                     for location in raw["trace"]],
                           **RULES[raw["rule_id"]], "classification": "REVIEW_REQUIRED",
                           "confidence": "CONDITIONAL_SOURCE_FLOW"}
                finding["id"] = "WT-CODE-" + _sha(_json(finding))[:20].upper()
                findings.append(finding)
            issues = [{**issue, "path": _alias(issue["path"])} for issue in analysis.issues]
        except Exception:
            # A broken analysis contract cannot produce a clean result.
            findings, issues, counters = [], [], {}
            errors.add("ANALYSIS_UNAVAILABLE")
        findings = sorted({item["id"]: item for item in findings}.values(),
                          key=lambda item: (item["path"], item["line"], item["rule_id"], item["id"]))
        issues = sorted({(item["path"], item["line"], item["reason"]): item for item in issues}.values(),
                        key=lambda item: (item["path"], item["line"], item["reason"]))
        incomplete = bool(errors or issues)
        status, code = (("INCONCLUSIVE", 2) if incomplete else
                        ("REVIEW_REQUIRED", 1) if findings else ("NO_PATTERN_MATCH", 0))
        report = {
            "schema": SCHEMA, "target_code_executed": False,
            "external_systems_contacted": False, "model_used": False,
            "inspected_source_modified": False,
            "qualification": {"status": status, "complete_input": not incomplete,
                              "confirmed_vulnerabilities": 0, "limited_not_exhaustive": True},
            "coverage": {
                "supported_extensions": list(SUFFIXES),
                "selection_mode": "explicit" if files is not None else "bounded_discovery",
                "excluded_directories": list(EXCLUDED_DIRECTORIES),
                "input_files": inventory, "input_digest": _sha(_json(inventory)),
                "directory_entries_seen": entries, "entries_excluded_or_unsupported": ignored,
                "file_limits": dict(FILE_LIMITS), "analysis_limits": dict(LIMITS),
                "python_analysis": {"counters": counters, "issues": issues},
            },
            "limitations": list(LIMITATIONS),
            "summary": {"files_inspected": len(inventory), "findings": len(findings),
                        "input_errors": len(errors), "analysis_issues": len(issues)},
            "findings": findings, "errors": sorted(errors),
        }
        _validate_report(report)
        rendered = _render(report)
        if any(len(raw) > MAX_ARTIFACT_BYTES for raw in rendered.values()):
            raise ValueError("code evidence exceeds its artifact bound")
        for name, raw in rendered.items():
            _publish(output, name, raw)
        _publish(output, MANIFEST_NAME, _json({
            "schema": MANIFEST_SCHEMA, "state": "COMPLETE",
            "qualification_status": status, "input_digest": report["coverage"]["input_digest"],
            "files": {name: {"bytes": len(raw), "sha256": _sha(raw)}
                      for name, raw in sorted(rendered.items())},
        }))
        return CodeScanOutcome(report, code)
    finally:
        os.close(output)


def _integer(value: Any, minimum: int = 0, maximum: int = MAX_ARTIFACT_BYTES) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _validate_report(report: dict[str, Any]) -> None:
    if (type(report) is not dict or set(report) != {
            "schema", "target_code_executed", "external_systems_contacted", "model_used",
            "inspected_source_modified", "qualification", "coverage", "limitations", "summary",
            "findings", "errors"} or report["schema"] != SCHEMA
            or any(report[key] is not False for key in ("target_code_executed",
                "external_systems_contacted", "model_used", "inspected_source_modified"))
            or report["limitations"] != LIMITATIONS):
        raise ValueError
    coverage = report["coverage"]
    if (type(coverage) is not dict or set(coverage) != {
            "supported_extensions", "selection_mode", "excluded_directories", "input_files",
            "input_digest", "directory_entries_seen", "entries_excluded_or_unsupported",
            "file_limits", "analysis_limits", "python_analysis"}
            or coverage["supported_extensions"] != list(SUFFIXES)
            or coverage["selection_mode"] not in {"explicit", "bounded_discovery"}
            or coverage["excluded_directories"] != list(EXCLUDED_DIRECTORIES)
            or _json(coverage["file_limits"]) != _json(FILE_LIMITS)
            or _json(coverage["analysis_limits"]) != _json(LIMITS)
            or not _integer(coverage["directory_entries_seen"], maximum=MAX_ENTRIES)
            or not _integer(coverage["entries_excluded_or_unsupported"],
                            maximum=coverage["directory_entries_seen"])):
        raise ValueError
    if coverage["selection_mode"] == "explicit" and (
            coverage["directory_entries_seen"] or coverage["entries_excluded_or_unsupported"]):
        raise ValueError
    inventory, findings, errors = coverage["input_files"], report["findings"], report["errors"]
    if (type(inventory) is not list or len(inventory) > MAX_FILES
            or type(findings) is not list or len(findings) > MAX_FINDINGS
            or type(errors) is not list or any(type(item) is not str for item in errors)
            or errors != sorted(set(errors)) or not set(errors) <= INPUT_ERRORS):
        raise ValueError
    by_path = {}
    for item in inventory:
        if (type(item) is not dict or set(item) != {
                "path", "source_path_sha256", "sha256", "bytes", "lines"}
                or type(item["source_path_sha256"]) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", item["source_path_sha256"])
                or type(item["sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
                or item["path"] != "source-" + item["source_path_sha256"] + ".py"
                or not _integer(item["bytes"], maximum=MAX_FILE_BYTES)
                or not _integer(item["lines"], 1, item["bytes"] + 1)
                or (item["bytes"] == 0 and item["sha256"] != _sha(b""))
                or item["path"] in by_path):
            raise ValueError
        by_path[item["path"]] = item
    if (inventory != sorted(inventory, key=lambda item: item["path"])
            or sum(item["bytes"] for item in inventory) > MAX_TOTAL_BYTES
            or coverage["input_digest"] != _sha(_json(inventory))
            or (not inventory and "NO_SUPPORTED_SOURCE" not in errors)
            or (inventory and "NO_SUPPORTED_SOURCE" in errors)):
        raise ValueError

    def valid_location(item: dict[str, Any]) -> bool:
        return (type(item["path"]) is str and item["path"] in by_path
                and _integer(item["line"], 1, by_path[item["path"]]["lines"]))

    seen = set()
    for finding in findings:
        if (type(finding) is not dict or set(finding) != {
                "id", "rule_id", "path", "line", "source_kind", "sink_kind", "trace",
                "title", "cwe", "potential_severity", "classification", "confidence"}
                or type(finding["rule_id"]) is not str or finding["rule_id"] not in RULES
                or not valid_location(finding)
                or finding["classification"] != "REVIEW_REQUIRED"
                or finding["confidence"] != "CONDITIONAL_SOURCE_FLOW"
                or type(finding["source_kind"]) is not str or finding["source_kind"] not in SOURCE_KINDS
                or type(finding["sink_kind"]) is not str or finding["sink_kind"] not in SINK_KINDS
                or finding["sink_kind"] != RULE_SINKS[finding["rule_id"]]
                or any(finding[key] != value for key, value in RULES[finding["rule_id"]].items())):
            raise ValueError
        trace = finding["trace"]
        if type(trace) is not list or not 2 <= len(trace) <= MAX_TRACE_LOCATIONS:
            raise ValueError
        for item in trace:
            if (type(item) is not dict or set(item) != {"path", "line", "kind"}
                    or not valid_location(item) or type(item["kind"]) is not str
                    or item["kind"] not in TRACE_KINDS):
                raise ValueError
        if (trace[0]["kind"] != "SOURCE" or trace[-1]["kind"] != "SINK"
                or trace[-1]["path"] != finding["path"] or trace[-1]["line"] != finding["line"]
                or any(item["kind"] in {"SOURCE", "SINK"} for item in trace[1:-1])):
            raise ValueError
        identity = {key: value for key, value in finding.items() if key != "id"}
        if (finding["id"] != "WT-CODE-" + _sha(_json(identity))[:20].upper()
                or finding["id"] in seen):
            raise ValueError
        seen.add(finding["id"])
    if findings != sorted(findings, key=lambda item: (
            item["path"], item["line"], item["rule_id"], item["id"])):
        raise ValueError
    analysis = coverage["python_analysis"]
    if type(analysis) is not dict or set(analysis) != {"counters", "issues"}:
        raise ValueError
    counters, issues = analysis["counters"], analysis["issues"]
    if (type(counters) is not dict or type(issues) is not list or len(issues) > MAX_FINDINGS):
        raise ValueError
    if counters:
        if (set(counters) != set(COUNTER_NAMES)
                or any(not _integer(value, maximum=1_000_000_000) for value in counters.values())
                or "ANALYSIS_UNAVAILABLE" in errors
                or counters["files_selected"] != len(inventory)
                or counters["files_parsed"] > len(inventory)
                or counters["source_bytes"] != sum(item["bytes"] for item in inventory)
                or not counters["files_parsed"] <= counters["ast_nodes"] <= LIMITS["ast_nodes"]
                or counters["eval_steps"] > LIMITS["eval_steps"]
                or counters["functions_analyzed"] > LIMITS["eval_steps"]
                or counters["sinks_considered"] > LIMITS["eval_steps"]
                or (findings and not (counters["files_parsed"] and counters["eval_steps"]
                                      and counters["sinks_considered"]))
                or counters["files_parsed"] < len(inventory) and not issues):
            raise ValueError
    elif "ANALYSIS_UNAVAILABLE" not in errors or issues or findings:
        raise ValueError
    identities = []
    for issue in issues:
        if (type(issue) is not dict or set(issue) != {"path", "line", "reason"}
                or not valid_location(issue) or type(issue["reason"]) is not str
                or issue["reason"] not in ISSUE_CODES):
            raise ValueError
        identities.append((issue["path"], issue["line"], issue["reason"]))
    if identities != sorted(set(identities)):
        raise ValueError
    incomplete = bool(errors or issues)
    status = "INCONCLUSIVE" if incomplete else "REVIEW_REQUIRED" if findings else "NO_PATTERN_MATCH"
    if (_json(report["qualification"]) != _json({
            "status": status, "complete_input": not incomplete,
            "confirmed_vulnerabilities": 0, "limited_not_exhaustive": True})
            or _json(report["summary"]) != _json({
                "files_inspected": len(inventory), "findings": len(findings),
                "input_errors": len(errors), "analysis_issues": len(issues)})):
        raise ValueError


def _load_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)


def verify_code_evidence(evidence_dir: str | Path) -> dict[str, Any]:
    """Check closed saved evidence, not producer authenticity or original source."""
    try:
        directory = _open_directory(Path(evidence_dir))
        try:
            manifest = _load_json(_read_file(directory, MANIFEST_NAME, 16_384))
            if (type(manifest) is not dict or set(manifest) != {
                    "schema", "state", "qualification_status", "input_digest", "files"}
                    or manifest["schema"] != MANIFEST_SCHEMA or manifest["state"] != "COMPLETE"
                    or type(manifest["files"]) is not dict
                    or set(manifest["files"]) != {REPORT_NAME, MARKDOWN_NAME, SARIF_NAME}):
                raise ValueError
            artifacts = {}
            for name in (REPORT_NAME, MARKDOWN_NAME, SARIF_NAME):
                raw = _read_file(directory, name, MAX_ARTIFACT_BYTES)
                if _json(manifest["files"][name]) != _json({"bytes": len(raw), "sha256": _sha(raw)}):
                    raise ValueError
                artifacts[name] = raw
            report = _load_json(artifacts[REPORT_NAME])
            _validate_report(report)
            if (manifest["qualification_status"] != report["qualification"]["status"]
                    or manifest["input_digest"] != report["coverage"]["input_digest"]
                    or _render(report) != artifacts):
                raise ValueError
            return report
        finally:
            os.close(directory)
    except Exception:
        raise ValueError("code evidence is incomplete, unsafe or inconsistent") from None


def verify_code_source(evidence_dir: str | Path, root: str | Path, *,
                       files: Sequence[str] | None = None) -> dict[str, Any]:
    """Bind saved evidence to a fresh deterministic analysis of supplied source.

    Explicit selections must be supplied again because evidence omits original
    paths. Input failures cannot be bound: their rejected paths were not saved.
    Analyzer coverage issues are allowed and must reproduce exactly. This is
    source reanalysis, not producer authentication or proof of exploitability.
    """
    try:
        report = verify_code_evidence(evidence_dir)
        explicit = report["coverage"]["selection_mode"] == "explicit"
        if explicit != (files is not None) or report["errors"]:
            raise ValueError
        parent = Path(os.path.abspath(evidence_dir)).parent
        # verify_code_evidence has already rejected symlinks in this path. The
        # scanner also opens the temporary output descriptor with O_NOFOLLOW.
        with tempfile.TemporaryDirectory(prefix="wolftrap-code-reanalysis-", dir=parent) as temporary:
            outcome = scan_code(root, temporary, files=files)
            if _json(outcome.report) != _json(report):
                raise ValueError
        return report
    except Exception:
        raise ValueError(
            "code source reanalysis failed: readable input, selection, source or analysis does not match"
        ) from None
