"""Bounded offline review of declared paths and WolfAlibi lab gate journals.

Imported JSON and a public key supplied by the same JSON are not trust roots.
This module checks record consistency, never grants authority or executes input.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .agent_scan import _json, _open_directory, _output_directory, _publish, _read_file, _sha


TRACE_SCHEMA = "wolf.authority-gate.trace.v1"
EVENT_SCHEMA = "wolf.authority-gate.event.v1"
CHECKPOINT_SCHEMA = "wolf.authority-gate.checkpoint.v1"
SIGNED_SCHEMA = "wolfalibi.signed-record.v1"
READINESS_SCHEMA = "wolf.authority-readiness/v1"
REPORT_SCHEMA = "wolftrap.authority-assurance-review/v1"
MANIFEST_SCHEMA = "wolftrap.authority-assurance-manifest/v1"
REPORT_NAME = "authority-assurance.json"
MARKDOWN_NAME = "authority-assurance.md"
MANIFEST_NAME = "authority-assurance.manifest.json"
MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_EVENTS = 1024
MAX_PATHS = 64
MAX_INTEGER = (1 << 63) - 1
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX128 = re.compile(r"[0-9a-f]{128}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
REASON = re.compile(r"[A-Z][A-Z0-9_]{0,95}\Z")
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\.json\Z")
ZERO_HASH = "0" * 64
STAGES = {
    "ENROLLMENT": {"ENROLLED"},
    "ATTEMPT": {"REQUESTED"},
    "DECISION": {"ALLOWED", "DENIED"},
    "EFFECT": {"COMMITTED"},
    "RECOVERY": {"ALREADY_COMMITTED"},
}
ANCHOR_KEYS = {
    "first_sequence", "last_sequence", "previous_event_sha256", "head_event_sha256",
    "journal_last_sequence", "journal_head_event_sha256", "event_count", "complete",
}
EVENT_KEYS = {
    "schema", "event_id", "attempt_id", "source", "gate_instance_id", "target_id",
    "sequence", "previous_event_sha256", "observed_at_ms", "operation_id",
    "request_sha256", "grant_sha256", "policy_sha256", "policy_generation",
    "stage", "outcome", "reason_code", "effect", "assurance", "current_authorization",
}
BINDING = ("operation_id", "request_sha256", "grant_sha256", "policy_sha256",
           "policy_generation", "gate_instance_id", "target_id")
RULES = {
    "WT-GATE-001": "Recorded effect has no preceding allowed decision for this attempt",
    "WT-GATE-002": "Recorded effect follows a denial for this attempt",
    "WT-GATE-003": "Allowed decision or effect changed the recorded request binding",
    "WT-GATE-004": "One operation has multiple recorded counter transitions",
    "WT-GATE-005": "Counter transition or receipt observations are inconsistent",
    "WT-GATE-006": "Recovery does not match a previously recorded effect receipt",
    "WT-GATE-007": "Attempt or decision records are repeated or out of order",
    "WT-PATH-001": "Declared protected path has no enforcing gate",
    "WT-PATH-002": "Declared path lacks an independent effect observer",
    "WT-PATH-003": "Declared revocation check does not occur at commit",
    "WT-PATH-004": "Declared replay state is not durable",
}


def canonical_bytes(value: Any) -> bytes:
    """Match the native signed-record digest; this is not signature verification."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _keys(value: Any, expected: set[str]) -> None:
    if type(value) is not dict or set(value) != expected:
        raise ValueError("unsupported or incomplete authority evidence fields")


def _int(value: Any, minimum: int = 0) -> None:
    if type(value) is not int or not minimum <= value <= MAX_INTEGER:
        raise ValueError("authority evidence integer outside bounds")


def _match(value: Any, pattern: re.Pattern[str], nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise ValueError("authority evidence identifier outside contract")


def _duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate authority evidence field")
        result[key] = value
    return result


def _load(raw: bytes) -> dict[str, Any]:
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_INPUT_BYTES or b"\x00" in raw:
        raise ValueError("authority evidence is empty, binary or outside bounds")

    def reject_constant(_value: str) -> None:
        raise ValueError("non-finite authority evidence number")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_duplicates,
                           parse_constant=reject_constant)
    except (RecursionError, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("authority evidence is not bounded UTF-8 JSON") from None
    if type(value) is not dict:
        raise ValueError("authority evidence root must be an object")
    return value


def _signed(value: Any) -> dict[str, Any]:
    _keys(value, {"schema", "payload", "signature"})
    if value["schema"] != SIGNED_SCHEMA or type(value["payload"]) is not dict:
        raise ValueError("unsupported signed-record envelope")
    _match(value["signature"], HEX128)
    return value["payload"]


def _anchor_types(anchor: dict[str, Any]) -> None:
    for key in ("first_sequence", "last_sequence", "journal_last_sequence", "event_count"):
        _int(anchor[key])
    for key in ("previous_event_sha256", "head_event_sha256", "journal_head_event_sha256"):
        _match(anchor[key], HEX64)
    if type(anchor["complete"]) is not bool:
        raise ValueError("invalid local coverage declaration")


def parse_authority_trace(raw: bytes) -> dict[str, Any]:
    """Validate types and finite vocabulary, without trusting any supplied key."""
    doc = _load(raw)
    _keys(doc, {"schema", "producer", "gate_public_key", "events", "anchor", "checkpoint"})
    if doc["schema"] != TRACE_SCHEMA or doc["producer"] != "wolfalibi.shirudo":
        raise ValueError("unsupported authority trace schema or producer")
    _match(doc["gate_public_key"], HEX64)
    if type(doc["events"]) is not list or len(doc["events"]) > MAX_EVENTS:
        raise ValueError("authority event count outside bounds")
    anchor = doc["anchor"]
    _keys(anchor, ANCHOR_KEYS)
    _anchor_types(anchor)
    checkpoint = _signed(doc["checkpoint"])
    _keys(checkpoint, ANCHOR_KEYS | {
        "schema", "gate_instance_id", "target_id", "policy_sha256", "policy_generation",
        "scope", "current_authorization", "enrollment",
    })
    _anchor_types(checkpoint)
    if (checkpoint["schema"] != CHECKPOINT_SCHEMA
            or checkpoint["scope"] != "LOCAL_JOURNAL_ONLY"
            or checkpoint["current_authorization"] is not False):
        raise ValueError("unsupported checkpoint assurance")
    _match(checkpoint["gate_instance_id"], HEX32)
    _match(checkpoint["target_id"], IDENTIFIER)
    _match(checkpoint["policy_sha256"], HEX64)
    _int(checkpoint["policy_generation"])
    enrollment = checkpoint["enrollment"]
    _keys(enrollment, {"existing_committed_operations", "existing_counter", "scope"})
    _int(enrollment["existing_committed_operations"])
    _int(enrollment["existing_counter"])
    if enrollment["scope"] not in ("NEW_STATE", "LEGACY_STATE"):
        raise ValueError("unsupported enrollment scope")
    for envelope in doc["events"]:
        event = _signed(envelope)
        _keys(event, EVENT_KEYS)
        if (event["schema"] != EVENT_SCHEMA or event["source"] != "wolfalibi.shirudo"
                or event["assurance"] != "LAB_COUNTER_ONLY"
                or event["current_authorization"] is not False):
            raise ValueError("unsupported event assurance")
        for key in ("event_id", "gate_instance_id"):
            _match(event[key], HEX32)
        for key in ("attempt_id", "operation_id"):
            _match(event[key], HEX32, nullable=True)
        for key in ("previous_event_sha256", "policy_sha256"):
            _match(event[key], HEX64)
        for key in ("request_sha256", "grant_sha256"):
            _match(event[key], HEX64, nullable=True)
        _match(event["target_id"], IDENTIFIER)
        _match(event["reason_code"], REASON)
        _int(event["sequence"], 1)
        _int(event["observed_at_ms"])
        _int(event["policy_generation"])
        if (type(event["stage"]) is not str or event["stage"] not in STAGES
                or event["outcome"] not in STAGES[event["stage"]]):
            raise ValueError("unsupported event stage or outcome")
        if event["stage"] != "ENROLLMENT" and event["attempt_id"] is None:
            raise ValueError("non-enrollment event lacks attempt identity")
        effect = event["effect"]
        if effect is not None:
            _keys(effect, {"name", "counter_before", "counter_after", "receipt_sha256"})
            if effect["name"] != "increment_counter":
                raise ValueError("unsupported protected effect")
            _int(effect["counter_before"])
            _int(effect["counter_after"])
            _match(effect["receipt_sha256"], HEX64)
        if event["stage"] in ("EFFECT", "RECOVERY"):
            if effect is None or event["operation_id"] is None:
                raise ValueError("effect observation lacks effect or operation")
        elif effect is not None:
            raise ValueError("non-effect event contains an effect")
    return doc


def _alias(value: str | None, prefix: str) -> str | None:
    return None if value is None else prefix + "-" + _sha(value.encode("ascii"))[:16]


def inspect_authority_trace(doc: dict[str, Any]) -> dict[str, Any]:
    """Diagnose inconsistencies in validated records, not in an unseen host."""
    events = [envelope["payload"] for envelope in doc["events"]]
    anchor, checkpoint = doc["anchor"], doc["checkpoint"]["payload"]
    gaps: list[str] = []
    findings: list[dict[str, Any]] = []

    def gap(reason: str) -> None:
        if reason not in gaps:
            gaps.append(reason)

    def finding(rule: str, event: dict[str, Any]) -> None:
        item = {"rule_id": rule, "title": RULES[rule], "sequence": event["sequence"],
                "attempt": _alias(event["attempt_id"], "attempt"),
                "operation": _alias(event["operation_id"], "operation"),
                "classification": "RECORDED_INCONSISTENCY"}
        if item not in findings:
            findings.append(item)

    if not events:
        gap("No local journal events were supplied.")
    if any(checkpoint[key] != anchor[key] for key in ANCHOR_KEYS):
        gap("Checkpoint and export anchor disagree.")
    if anchor["event_count"] != len(events):
        gap("Declared event count differs from the observed event count.")
    if not anchor["complete"]:
        gap("The export declares a partial local journal interval.")
    if (anchor["first_sequence"] != 1 or anchor["previous_event_sha256"] != ZERO_HASH
            or anchor["last_sequence"] != anchor["journal_last_sequence"]
            or anchor["head_event_sha256"] != anchor["journal_head_event_sha256"]):
        gap("The export does not span the declared local journal from genesis to head.")
    if checkpoint["enrollment"]["scope"] == "LEGACY_STATE":
        gap("Enrollment followed pre-existing state; earlier actions are not covered.")
    if (checkpoint["enrollment"]["scope"] == "NEW_STATE"
            and (checkpoint["enrollment"]["existing_counter"] != 0
                 or checkpoint["enrollment"]["existing_committed_operations"] != 0)):
        gap("New-state enrollment declares nonempty historical state.")
    previous = anchor["previous_event_sha256"]
    expected_sequence = anchor["first_sequence"]
    previous_time = -1
    seen_ids: set[str] = set()
    for envelope, event in zip(doc["events"], events):
        if event["sequence"] != expected_sequence:
            gap("Event sequence is missing, repeated or out of order.")
        if event["previous_event_sha256"] != previous:
            gap("The local event hash chain is discontinuous.")
        if event["event_id"] in seen_ids:
            gap("An event identity is repeated.")
        seen_ids.add(event["event_id"])
        if event["observed_at_ms"] < previous_time:
            gap("Recorded observation time moves backward.")
        if event["policy_generation"] > checkpoint["policy_generation"]:
            gap("An event policy generation exceeds the current checkpoint generation.")
        previous_time = event["observed_at_ms"]
        if (event["gate_instance_id"] != checkpoint["gate_instance_id"]
                or event["target_id"] != checkpoint["target_id"]):
            gap("Events mix gate instances or targets relative to the checkpoint.")
        if event["policy_sha256"] != checkpoint["policy_sha256"]:
            gap("An event disagrees with this native gate's immutable policy hash.")
        previous = _sha(canonical_bytes(envelope))
        expected_sequence = event["sequence"] + 1
    if events and (events[-1]["sequence"] != anchor["last_sequence"]
                   or previous != anchor["head_event_sha256"]):
        gap("Observed journal tail does not match its declared anchor.")
    if (not events or events[0]["stage"] != "ENROLLMENT"
            or events[0]["reason_code"] != checkpoint["enrollment"]["scope"]
            or sum(event["stage"] == "ENROLLMENT" for event in events) != 1):
        gap("A unique matching enrollment record is unavailable.")

    attempts: dict[str, dict[str, Any]] = {}
    committed: dict[str, list[dict[str, Any]]] = {}
    prior_counter = checkpoint["enrollment"]["existing_counter"]
    for event in events:
        stage = event["stage"]
        if stage == "ENROLLMENT":
            continue
        attempt_id = event["attempt_id"]
        state = attempts.setdefault(attempt_id, {"request": None, "decisions": [],
                                                "effects": [], "recoveries": []})
        if stage == "ATTEMPT":
            if state["request"] is not None or state["decisions"] or state["effects"]:
                finding("WT-GATE-007", event)
            if state["request"] is None:
                state["request"] = event
        elif stage == "DECISION":
            if state["request"] is None:
                gap("A decision lacks its preceding attempt observation.")
            if state["decisions"] or state["effects"] or state["recoveries"]:
                finding("WT-GATE-007", event)
            if event["outcome"] == "ALLOWED":
                if any(event[key] is None for key in ("operation_id", "request_sha256", "grant_sha256")):
                    finding("WT-GATE-003", event)
                if (state["request"] is not None
                        and any(event[key] != state["request"][key] for key in BINDING)):
                    finding("WT-GATE-003", event)
            state["decisions"].append(event)
        elif stage == "EFFECT":
            if state["request"] is None:
                gap("An effect lacks its preceding attempt observation.")
            decision = state["decisions"][-1] if state["decisions"] else None
            if decision is None:
                finding("WT-GATE-001", event)
                gap("An effect lacks a preceding gate decision observation.")
            elif decision["outcome"] == "DENIED":
                finding("WT-GATE-002", event)
            elif any(event[key] != decision[key] for key in BINDING):
                finding("WT-GATE-003", event)
            if (state["request"] is not None
                    and any(event[key] != state["request"][key] for key in BINDING)):
                finding("WT-GATE-003", event)
            effect = event["effect"]
            if (effect["counter_after"] != effect["counter_before"] + 1
                    or effect["counter_before"] != prior_counter):
                finding("WT-GATE-005", event)
            prior_counter = effect["counter_after"]
            previous_effects = committed.setdefault(event["operation_id"], [])
            if previous_effects:
                if any(old["effect"] != effect for old in previous_effects):
                    finding("WT-GATE-004", event)
                else:
                    finding("WT-GATE-005", event)
            previous_effects.append(event)
            state["effects"].append(event)
        else:  # Historical receipt recovery never issues fresh authority.
            if state["request"] is None:
                gap("A recovery lacks its preceding attempt observation.")
            elif any(event[key] != state["request"][key] for key in BINDING):
                finding("WT-GATE-003", event)
            known = committed.get(event["operation_id"], [])
            if not known:
                gap("The recovered operation predates or is absent from this journal interval.")
            elif not any(event["effect"] == old["effect"]
                         and all(event[key] == old[key] for key in BINDING
                                 if key != "policy_generation") for old in known):
                finding("WT-GATE-006", event)
            if state["effects"] or state["decisions"] or state["recoveries"]:
                finding("WT-GATE-007", event)
            state["recoveries"].append(event)

    outcomes: list[dict[str, Any]] = []
    for attempt_id, state in attempts.items():
        if state["request"] is None:
            outcome = "UNKNOWN"
        elif state["effects"]:
            outcome = "COMMITTED_RECORDED"
        elif state["recoveries"]:
            outcome = "RECOVERED_RECORDED"
        elif state["decisions"] and state["decisions"][-1]["outcome"] == "DENIED":
            outcome = "DENIED_RECORDED"
        else:
            outcome = "UNKNOWN"
            gap("An attempted or allowed operation has no terminal outcome observation.")
        outcomes.append({"attempt": _alias(attempt_id, "attempt"),
                         "operation": _alias(state["request"]["operation_id"], "operation")
                         if state["request"] else None,
                         "attempted": state["request"] is not None,
                         "outcome": outcome,
                         "recorded_effect_count": len(state["effects"]),
                         "absence_of_unobserved_effects_proven": False})
    return {"findings": findings, "gaps": gaps, "outcomes": outcomes,
            "event_count": len(events), "path_count": 0,
            "coverage_scope": "LOCAL_JOURNAL_ONLY",
            "coverage_declaration": anchor["complete"],
            "not_evaluated": ["source authenticity", "signature validity", "independent effect custody",
                              "paths outside this gate", "resource/action plaintext semantics",
                              "delegation scope", "live production behavior"]}


def inspect_readiness(raw: bytes) -> dict[str, Any]:
    """Check a declared inventory for gaps; it is not a host inspection."""
    doc = _load(raw)
    _keys(doc, {"schema", "inventory_complete", "paths"})
    if doc["schema"] != READINESS_SCHEMA or type(doc["inventory_complete"]) is not bool:
        raise ValueError("unsupported readiness manifest")
    paths = doc["paths"]
    if type(paths) is not list or not 1 <= len(paths) <= MAX_PATHS:
        raise ValueError("declared path count outside bounds")
    vocabulary = {
        "gate_mode": {"ENFORCED", "ADVISORY", "ABSENT", "UNKNOWN"},
        "effect_observer": {"INDEPENDENT", "GATE_ONLY", "NONE", "UNKNOWN"},
        "revocation": {"COMMIT_TIME", "ADMISSION_ONLY", "NONE", "UNKNOWN"},
        "replay": {"DURABLE", "VOLATILE", "NONE", "UNKNOWN"},
    }
    wanted = {"gate_mode": ("ENFORCED", "WT-PATH-001"),
              "effect_observer": ("INDEPENDENT", "WT-PATH-002"),
              "revocation": ("COMMIT_TIME", "WT-PATH-003"),
              "replay": ("DURABLE", "WT-PATH-004")}
    gaps = [] if doc["inventory_complete"] else ["The path inventory is declared incomplete."]
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in paths:
        _keys(path, {"path_id", "gate_id"} | set(vocabulary))
        _match(path["path_id"], IDENTIFIER)
        _match(path["gate_id"], IDENTIFIER, nullable=True)
        if path["path_id"] in seen:
            raise ValueError("repeated declared path identity")
        seen.add(path["path_id"])
        for field, values in vocabulary.items():
            if type(path[field]) is not str or path[field] not in values:
                raise ValueError("unsupported readiness value")
            if path[field] == "UNKNOWN":
                gap = "At least one declared path has an unknown " + field + "."
                if gap not in gaps:
                    gaps.append(gap)
            elif path[field] != wanted[field][0] or (field == "gate_mode" and path["gate_id"] is None):
                rule = wanted[field][1]
                findings.append({"rule_id": rule, "title": RULES[rule],
                                 "path": _alias(path["path_id"], "path"),
                                 "classification": "DECLARED_GAP"})
    return {"findings": findings, "gaps": gaps, "outcomes": [], "event_count": 0,
            "path_count": len(paths), "coverage_scope": "DECLARED_INVENTORY_ONLY",
            "coverage_declaration": doc["inventory_complete"],
            "not_evaluated": ["source authenticity", "actual gate placement", "actual host enforcement",
                              "claimed observer independence", "inventory completeness",
                              "live production behavior"]}


def _review(raw: bytes | None, file: str, mode: str) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {
        "findings": [], "gaps": ["Input is unavailable, malformed, unsafe or outside the supported bounds."],
        "outcomes": [], "event_count": 0, "path_count": 0, "coverage_scope": "UNKNOWN",
        "coverage_declaration": False, "not_evaluated": ["all authority and effect claims"],
    }
    if raw is not None:
        try:
            result = (inspect_authority_trace(parse_authority_trace(raw)) if mode == "trace"
                      else inspect_readiness(raw))
        except (ValueError, TypeError, RecursionError, OverflowError):
            pass
    status, code = (("INCONCLUSIVE", 2) if result["gaps"] else
                    ("REVIEW_REQUIRED", 1) if result["findings"] else
                    ("NO_RECORDED_MISMATCH" if mode == "trace" else "NO_RECORDED_GAP", 0))
    report = {
        "schema": REPORT_SCHEMA, "mode": mode,
        "qualification": {"status": status, "source_authentication": "UNVERIFIED_IMPORT",
                          "signature_verification": "NOT_PERFORMED", "current_authorization": False,
                          "production_readiness": "NOT_ESTABLISHED", "live_intrusion_proven": False},
        "input": {"file_alias": _alias(file, "file"), "bytes": len(raw) if raw is not None else None,
                  "sha256": _sha(raw) if raw is not None else None,
                  "limits": {"bytes": MAX_INPUT_BYTES, "events": MAX_EVENTS, "paths": MAX_PATHS}},
        "summary": {"events": result["event_count"], "paths": result["path_count"],
                    "findings": len(result["findings"]), "gaps": len(result["gaps"]),
                    "attempts": len(result["outcomes"])},
        **result,
        "network_contacted": False, "model_used": False, "source_modified": False,
        "target_code_executed": False,
        "limitations": [
            "Only imported declarations and records are reviewed; no live host or hidden path is observed.",
            "A supplied signature, public key, hash chain or complete flag cannot authenticate its own source.",
            "Findings describe recorded inconsistencies or declared gaps, not independently proven effects.",
            "A recorded denial cannot prove that unobserved writes or transfers did not occur.",
            "A clean bounded review is not authorization, a security certification or production readiness.",
        ],
    }
    return report, code


def _render(report: dict[str, Any]) -> dict[str, bytes]:
    lines = ["# WolfTrap authority boundary review", "",
             "Status: " + report["qualification"]["status"], "",
             "Source authentication: UNVERIFIED_IMPORT. Current authorization: false.", "",
             "Coverage: " + report["coverage_scope"] + ".", "",
             "## Recorded findings", ""]
    lines.extend("- " + item["rule_id"] + ": " + item["title"] for item in report["findings"])
    lines.extend(["", "## Missing or uncertain evidence", ""])
    lines.extend("- " + gap for gap in report["gaps"])
    lines.extend(["", "## Attempt outcomes", ""])
    lines.extend("- " + item["attempt"] + ": " + item["outcome"] for item in report["outcomes"])
    lines.extend(["", "## Limits", ""])
    lines.extend("- " + value for value in report["limitations"])
    lines.append("")
    return {REPORT_NAME: _json(report), MARKDOWN_NAME: "\n".join(lines).encode("utf-8")}


def review_authority_trace(raw: bytes) -> tuple[dict[str, Any], int]:
    """Pure bounded review for adapters; returns (report, tri-state exit code)."""
    return _review(raw, "authority-trace.json", "trace")


def review_authority_readiness(raw: bytes) -> tuple[dict[str, Any], int]:
    return _review(raw, "authority-readiness.json", "readiness")


def _select(file: str) -> str:
    if type(file) is not str or FILENAME.fullmatch(file) is None:
        raise ValueError("authority input must be a simple .json filename")
    return file


def _read(root: Path, file: str) -> bytes:
    directory = _open_directory(root)
    try:
        return _read_file(directory, file, MAX_INPUT_BYTES)
    finally:
        os.close(directory)


def _scan(root: str | Path, file: str, output_dir: str | Path, mode: str) -> tuple[dict[str, Any], int]:
    file = _select(file)
    source = Path(root)
    output = _output_directory(source, Path(output_dir))
    try:
        raw = None
        try:
            raw = _read(source, file)
        except (ValueError, OSError):
            pass
        report, code = _review(raw, file, mode)
        try:
            if raw is not None and _read(source, file) != raw:
                report, code = _review(None, file, mode)
        except (ValueError, OSError):
            report, code = _review(None, file, mode)
        artifacts = _render(report)
        for name, content in artifacts.items():
            _publish(output, name, content)
        _publish(output, MANIFEST_NAME, _json({
            "schema": MANIFEST_SCHEMA, "state": "COMPLETE",
            "files": {name: {"bytes": len(content), "sha256": _sha(content)}
                      for name, content in sorted(artifacts.items())},
        }))
        return report, code
    finally:
        os.close(output)


def scan_authority_trace(root: str | Path, file: str,
                         output_dir: str | Path) -> tuple[dict[str, Any], int]:
    return _scan(root, file, output_dir, "trace")


def check_authority_readiness(root: str | Path, file: str,
                              output_dir: str | Path) -> tuple[dict[str, Any], int]:
    return _scan(root, file, output_dir, "readiness")


def verify_authority_trace(root: str | Path, file: str,
                           evidence_dir: str | Path) -> dict[str, Any]:
    """Regenerate all reports; verifies consistency only, never current authority."""
    file = _select(file)
    raw = None
    try:
        raw = _read(Path(root), file)
    except (ValueError, OSError):
        pass
    report, _ = _review(raw, file, "trace")
    artifacts = _render(report)
    directory = _open_directory(Path(evidence_dir))
    try:
        if set(os.listdir(directory)) != {REPORT_NAME, MARKDOWN_NAME, MANIFEST_NAME}:
            raise ValueError("authority evidence inventory is incomplete or unexpected")
        manifest = _load(_read_file(directory, MANIFEST_NAME, 16384))
        expected = {"schema": MANIFEST_SCHEMA, "state": "COMPLETE",
                    "files": {name: {"bytes": len(content), "sha256": _sha(content)}
                              for name, content in sorted(artifacts.items())}}
        if manifest != expected:
            raise ValueError("authority evidence manifest is inconsistent")
        for name, content in artifacts.items():
            if _read_file(directory, name, 4 * MAX_INPUT_BYTES) != content:
                raise ValueError("authority evidence does not replay against the selected input")
        return report
    finally:
        os.close(directory)
