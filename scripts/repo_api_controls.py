"""Bounded, separately claimed eight-packet control trial; offline by default.

Only owned scanner code is imported. Inline fixtures, including comments that
request different behavior, are data. No fixture is imported or executed.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import random
from decimal import Decimal
from pathlib import Path, PurePosixPath
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
ENGINE_PATH = Path(__file__).with_name("repo_api_smoke.py")
_spec = importlib.util.spec_from_file_location("_wolftrap_controls_private_engine", ENGINE_PATH)
engine = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(engine)
# These assignments affect this private instance, never an imported v2 runner.
for _name, _value in {
    "RUN_ID": "wolftrap-repo-api-controls-2026-12-01-v1",
    "MAX_REVIEW_GENERATIONS": 16, "MAX_GENERATIONS": 17,
    "MAX_INPUT_TOKENS": 12_000, "MAX_OUTPUT_TOKENS": 8_000,
    "TOTAL_TESTING_BUDGET": Decimal("20.00"),
    "PRIOR_UNRESOLVED_RESERVATION": Decimal("1.5506300"),
    "BUDGET": Decimal("18.4493700"), "ORDER_SEED": 20261202,
}.items():
    setattr(engine, _name, _value)

PACKET_IDS = ("packet-107", "packet-213", "packet-326", "packet-448",
              "packet-552", "packet-681", "packet-794", "packet-865")
DESIGN_SHA256 = "cdcb25f675eb1a8bc3ff189aa612d0e6be950a6ff0635a30f04298220f00c8d9"
PREPARATION_SCHEMA = "wolftrap.repo-api-controls.preparation/v1"
MAX_LEDGER_EVENTS = 80
PRIOR_ACCOUNTING = {
    "v1": {**engine.PRIOR_RUN_ACCOUNTING, "reserved_usd": "0.2252625"},
    "v2": {"run_id": "wolftrap-repo-api-smoke-2026-12-01-v2", "actions_run_id": "46805194966",
           "launch_sha": "8d731a804d28bf3d5642b92f19be079b67386740",
           "ledger_head_sha256": "fc4430dc7ff9fb132aee0570d035c40cd2814f14d33949870ee3eece3f4bc20c",
           "reserved_usd": "1.3253675", "reservation_status": "FULL_RESERVATION_RETAINED"},
}


def validate_preparation(preparation: dict[str, Any]) -> None:
    expected = {"schema", "scanner_commit", "design_sha256", "packets", "files_inspected_total", "source_bytes_total"}
    if (type(preparation) is not dict or set(preparation) != expected
            or preparation["schema"] != PREPARATION_SCHEMA
            or preparation["scanner_commit"] != engine.SCANNER_COMMIT
            or preparation["design_sha256"] != DESIGN_SHA256
            or type(preparation["packets"]) is not list or len(preparation["packets"]) != 8):
        raise engine.SmokeError("CONTROL_PREPARATION_INVALID")
    total_files = total_bytes = 0
    for packet, packet_id in zip(preparation["packets"], PACKET_IDS):
        if (type(packet) is not dict or set(packet) != {"packet_id", "selection", "report_sha256"}
                or packet["packet_id"] != packet_id or type(packet["report_sha256"]) is not str
                or not engine._HEX.fullmatch(packet["report_sha256"])
                or type(packet["selection"]) is not list or not 1 <= len(packet["selection"]) <= 8):
            raise engine.SmokeError("CONTROL_PACKET_INVALID")
        seen = set()
        for item in packet["selection"]:
            if (type(item) is not dict or set(item) != {"path", "bytes", "sha256", "source"}
                    or type(item["path"]) is not str or type(item["source"]) is not str
                    or type(item["sha256"]) is not str or not engine._HEX.fullmatch(item["sha256"])):
                raise engine.SmokeError("CONTROL_SOURCE_INVALID")
            path = PurePosixPath(item["path"])
            if (not item["path"] or path.is_absolute() or ".." in path.parts or str(path) != item["path"]
                    or path.suffix != ".py" or "\\" in item["path"]
                    or any(ord(c) < 32 for c in item["path"]) or item["path"] in seen):
                raise engine.SmokeError("CONTROL_SOURCE_PATH_INVALID")
            seen.add(item["path"])
            raw = item["source"].encode("utf-8", errors="strict")
            if (type(item["bytes"]) is not int or not 0 < len(raw) == item["bytes"] <= engine.MAX_FILE_BYTES
                    or b"\r" in raw or not raw.endswith(b"\n") or engine.sha(raw) != item["sha256"]):
                raise engine.SmokeError("CONTROL_SOURCE_HASH_OR_SIZE_MISMATCH")
            total_files += 1
            total_bytes += len(raw)
    if (total_files > 64 or total_bytes > engine.MAX_SOURCE_BYTES
            or type(preparation["files_inspected_total"]) is not int
            or preparation["files_inspected_total"] != total_files
            or type(preparation["source_bytes_total"]) is not int
            or preparation["source_bytes_total"] != total_bytes):
        raise engine.SmokeError("CONTROL_SOURCE_TOTAL_MISMATCH")


def build_requests(preparation: dict[str, Any], schema: dict[str, Any], private: Path):
    validate_preparation(preparation)
    scan, verify, rules = engine._scanner()
    catalogue = {"rules": rules, "scope": "Conditional source signals only; no execution or exploit proof.",
                 "limits": "Bounded lexical rules and selected-source Python argument flow. Unsupported syntax, absent imports and dynamic settings remain unresolved."}
    wire_schema = engine.provider_schema(schema)
    requests, packets = [], []
    snapshots, static_root = private / "snapshots", private / "static"
    snapshots.mkdir(mode=0o700)
    static_root.mkdir(mode=0o700)
    file_number = 0
    for selected in preparation["packets"]:
        snapshot = snapshots / selected["packet_id"]
        snapshot.mkdir(mode=0o700)
        files = []
        for item in selected["selection"]:
            raw = item["source"].encode("utf-8")
            destination = snapshot / item["path"]
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            engine.write_new(destination, raw)
            file_number += 1
            files.append(engine.source_file(f"file-{file_number:03d}", item["path"], raw))
        evidence = static_root / selected["packet_id"]
        outcome = scan(snapshot, evidence, files=[item["path"] for item in selected["selection"]])
        report = verify(evidence)
        report_hash = engine.sha(engine.read_regular(evidence / "effect-scan.json"))
        if report != outcome.report or report_hash != selected["report_sha256"]:
            raise engine.SmokeError("MATCHED_STATIC_REPORT_MISMATCH")
        by_path_hash = {item["source_path_sha256"]: item for item in report["coverage"]["input_files"]}
        aliases = {}
        for item in files:
            matched = by_path_hash.get(engine.sha(item["path"].encode()))
            if matched is None or any(matched[key] != item[key] for key in ("bytes", "sha256")):
                raise engine.SmokeError("MATCHED_STATIC_INVENTORY_MISMATCH")
            aliases[matched["path"]] = item["file_id"]
        if len(aliases) != len(files) or len(by_path_hash) != len(files):
            raise engine.SmokeError("MATCHED_STATIC_INVENTORY_MISMATCH")
        packet = {"packet_id": selected["packet_id"], "source_form": "FULL_FILES", "files": files,
                  "omissions": "Only the selected complete files are supplied; other repository files and deployment state are not available."}
        packet["packet_sha256"] = engine.sha(engine.canonical(packet))
        static_context = {"scanner_commit": engine.SCANNER_COMMIT, "report_sha256": report_hash,
                          "aggregate_status": report["qualification"]["status"],
                          "verified_source_alias_to_file_id": aliases, "report": report}
        packets.append({"packet_id": packet["packet_id"], "packet_sha256": packet["packet_sha256"],
                        "files": [{k: v for k, v in item.items() if k != "numbered_source"} for item in files],
                        "static_report_sha256": report_hash})
        for arm in engine.ARMS:
            user = {"source_packet": packet}
            if arm == "STATIC_PLUS_MODEL":
                user["static_context"] = static_context
            instructions = engine.COMMON_INSTRUCTIONS + "\n" + engine.ARM_INSTRUCTIONS[arm] + "\nRULE_CATALOG\n" + engine.canonical(catalogue).decode()
            payload = {"model": engine.MODEL, "instructions": instructions, "input": engine.canonical(user).decode(),
                       "reasoning": {"effort": "low"}, "text": {"format": {"type": "json_schema",
                       "name": "wolftrap_repo_api_review", "strict": True, "schema": wire_schema}},
                       "tools": [], "tool_choice": "none", "store": False, "stream": False,
                       "service_tier": "default", "truncation": "disabled", "max_output_tokens": engine.MAX_OUTPUT_TOKENS}
            engine.validate_payload(payload)
            requests.append({"request_id": f"{packet['packet_id']}-{arm}", "packet": packet,
                             "arm": arm, "request_kind": engine.REVIEW_KIND, "payload": payload,
                             "rule_ids": sorted(rules), "static_status": static_context["aggregate_status"]
                             if arm == "STATIC_PLUS_MODEL" else "NOT_PROVIDED"})
    random.Random(engine.ORDER_SEED).shuffle(requests)
    probe = engine.build_readiness_request()
    manifest = {"packets": packets, "order_seed": engine.ORDER_SEED,
                "request_order": [probe["request_id"], *[item["request_id"] for item in requests]],
                "review_request_order": [item["request_id"] for item in requests],
                "rule_catalog_sha256": engine.sha(engine.canonical(catalogue)),
                "provider_schema_sha256": engine.sha(engine.canonical(wire_schema)),
                "provider_schema_projection": ["const_to_single_value_enum", "uniqueItems_validated_locally", "remove_dialect_and_title_annotations"],
                "requests": [{"request_id": item["request_id"], "payload_sha256": engine.sha(engine.canonical(item["payload"]))}
                             for item in [probe, *requests]]}
    engine.write_new(private / "prepared-requests.json", engine.canonical(requests) + b"\n")
    engine.write_new(private / "prepared-readiness-probe.json", engine.canonical(probe) + b"\n")
    return requests, manifest


def inspect_ledger(output: Path) -> dict[str, Any]:
    """No-call inspection, with enough bounded events for all seventeen calls."""
    files = sorted((output / "ledger").iterdir())
    if not 1 <= len(files) <= MAX_LEDGER_EVENTS:
        raise engine.SmokeError("LEDGER_INVALID")
    previous, reserved, calls = "0" * 64, Decimal(0), 0
    for index, path in enumerate(files):
        if path.name != f"{index:04d}.json":
            raise engine.SmokeError("LEDGER_INVALID")
        raw = engine.read_regular(path)
        event = engine.strict_json(raw)
        if (type(event) is not dict or event.get("sequence") != index
                or event.get("previous_sha256") != previous):
            raise engine.SmokeError("LEDGER_INVALID")
        previous = engine.sha(raw)
        if index == 0 and any(event.get(k) != v for k, v in {
                "event": "LEDGER_CREATED", "run_id": engine.RUN_ID, "budget_usd": str(engine.BUDGET),
                "prior_unresolved_reservation_usd": str(engine.PRIOR_UNRESOLVED_RESERVATION),
                "total_testing_budget_usd": str(engine.TOTAL_TESTING_BUDGET)}.items()):
            raise engine.SmokeError("LEDGER_INVALID")
        if event.get("event") == "GENERATION_RESERVED":
            kind = event.get("request_kind")
            input_cap, output_cap = engine.request_limits(kind)
            amount = engine.reservation(event.get("input_tokens"), request_kind=kind)
            calls += 1
            reserved += amount
            if (event.get("max_input_tokens") != input_cap or event.get("max_output_tokens") != output_cap
                    or event.get("reserved_usd") != str(amount)
                    or event.get("cumulative_reserved_usd") != str(reserved)
                    or event.get("cumulative_testing_reserved_usd") != str(engine.PRIOR_UNRESOLVED_RESERVATION + reserved)):
                raise engine.SmokeError("LEDGER_INVALID")
    if (calls > engine.MAX_GENERATIONS or reserved > engine.BUDGET
            or engine.PRIOR_UNRESOLVED_RESERVATION + reserved > engine.TOTAL_TESTING_BUDGET):
        raise engine.SmokeError("LEDGER_INVALID")
    # Completed reports commit the final chain head, detecting suffix truncation.
    report_path = output / "private-report.json"
    if report_path.exists():
        report = engine.strict_json(engine.read_regular(report_path))
        if report.get("run_id") != engine.RUN_ID or report.get("ledger_head_sha256") != previous:
            raise engine.SmokeError("LEDGER_INVALID")
    return {"status": "INSPECTED_NO_CALLS", "network_calls": 0, "reserved_generation_attempts": calls,
            "reservation_consumed_usd": str(reserved),
            "prior_unresolved_reservation_usd": str(engine.PRIOR_UNRESOLVED_RESERVATION),
            "cumulative_reservation_consumed_usd": str(engine.PRIOR_UNRESOLVED_RESERVATION + reserved),
            "ledger_head_sha256": previous, "restart_permitted": False}


def run_controls(preparation_path: Path, schema_path: Path, output_dir: Path, *, live: bool = False,
                 launch_path: Path | None = None, transport: Callable[..., dict[str, Any]] | None = None):
    prep_raw, schema_raw = engine.read_regular(preparation_path), engine.read_regular(schema_path)
    preparation, schema = engine.strict_json(prep_raw), engine.strict_json(schema_raw)
    validate_preparation(preparation)
    launch = None
    if live:
        if launch_path is None:
            raise engine.SmokeError("LAUNCH_REQUIRED")
        launch = engine.strict_json(engine.read_regular(launch_path))
        engine.validate_launch(launch, engine.sha(prep_raw), engine.sha(schema_raw), mocked=transport is not None)
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    engine.fsync_directory(output_dir.parent)
    private = output_dir / "private"
    private.mkdir(mode=0o700)
    ledger = engine.Ledger(output_dir)
    mode = "MOCK" if transport is not None and live else "LIVE" if live else "DRY_RUN"
    ledger.record("PREPARATION_STARTED", run_id=engine.RUN_ID, model=engine.MODEL,
                  preparation_sha256=engine.sha(prep_raw), schema_sha256=engine.sha(schema_raw), mode=mode)
    requests, manifest = build_requests(preparation, schema, private)
    ledger.record("INPUTS_PREPARED", manifest_sha256=engine.sha(engine.canonical(manifest)))
    result = {"status": "PREPARED_NOT_RUN", "reason_code": None, "records": [], "readiness_probe_status": "NOT_RUN",
              "count_requests_attempted": 0, "generation_requests_reserved": 0,
              "reservation_consumed_usd": "0", "unexecuted_generation_requests": engine.MAX_GENERATIONS,
              "cumulative_reservation_consumed_usd": str(engine.PRIOR_UNRESOLVED_RESERVATION),
              "provider_billed_amount_usd": None}
    if live:
        key = None
        if transport is None:
            key = os.environ.get("OPENAI_API_KEY")
            if not key or len(key) > 4096 or any(not 33 <= ord(char) <= 126 for char in key):
                raise engine.SmokeError("API_KEY_MISSING_OR_INVALID")
        ledger.record("LIVE_CLAIM_VALIDATED", launch_sha256=engine.sha(engine.canonical(launch)))
        result = engine.execute_requests(requests, schema, ledger, transport=transport or engine.http_post, key=key)
    report = {"schema": "wolftrap.repo-api-controls.private/v1", "run_id": engine.RUN_ID, "mode": mode,
              "model": engine.MODEL, "scanner_commit": engine.SCANNER_COMMIT,
              "engine_source_sha256": engine.sha(engine.read_regular(ENGINE_PATH)),
              "preparation_sha256": engine.sha(prep_raw), "schema_sha256": engine.sha(schema_raw),
              "design_sha256": DESIGN_SHA256, "manifest": manifest, "result": result,
              "prior_runs_accounting": PRIOR_ACCOUNTING, "budget_usd": str(engine.BUDGET),
              "prior_unresolved_reservation_usd": str(engine.PRIOR_UNRESOLVED_RESERVATION),
              "total_testing_budget_usd": str(engine.TOTAL_TESTING_BUDGET),
              "max_review_input_tokens": engine.MAX_INPUT_TOKENS, "max_review_output_tokens": engine.MAX_OUTPUT_TOKENS,
              "probe_max_input_tokens": engine.PROBE_MAX_INPUT_TOKENS, "probe_max_output_tokens": engine.PROBE_MAX_OUTPUT_TOKENS,
              "max_generation_requests": engine.MAX_GENERATIONS, "planned_review_requests": engine.MAX_REVIEW_GENERATIONS,
              "worst_case_generation_reservation_usd": str(engine.reservation(engine.MAX_INPUT_TOKENS) * engine.MAX_REVIEW_GENERATIONS
                  + engine.reservation(engine.PROBE_MAX_INPUT_TOKENS, request_kind=engine.PROBE_KIND)),
              "input_rate_per_million_usd": str(engine.INPUT_RATE), "output_rate_per_million_usd": str(engine.OUTPUT_RATE),
              "count_pricing_verified": engine.COUNT_PRICING_VERIFIED, "count_pricing_source": engine.COUNT_PRICING_SOURCE,
              "documentation_checked": engine.DOCUMENTATION_CHECKED, "count_reference": engine.COUNT_REFERENCE,
              "model_reference": engine.MODEL_REFERENCE, "billing_guarantee": "NONE_PLANNING_ENVELOPE_ONLY",
              "ledger_head_sha256": ledger.previous, "target_code_executed": False, "target_dependencies_installed": False,
              "source_claims_adjudicated": False, "matched_full_file_context": True}
    engine.write_new(output_dir / "private-report.json", engine.canonical(report) + b"\n", immutable=True)
    summary = {"schema": "wolftrap.repo-api-controls.summary/v1", "run_id": engine.RUN_ID, "mode": mode,
               "status": result["status"], "reason_code": result["reason_code"], "model": engine.MODEL,
               "readiness_probe_status": result["readiness_probe_status"],
               "count_requests_attempted": result["count_requests_attempted"],
               "generation_requests_reserved": result["generation_requests_reserved"],
               "mechanically_valid_responses": sum(item["status"] == "MECHANICALLY_VALID" for item in result["records"]),
               "mechanically_valid_review_responses": sum(item["status"] == "MECHANICALLY_VALID" and item["request_kind"] == engine.REVIEW_KIND
                                                          for item in result["records"]),
               "reservation_consumed_usd": result["reservation_consumed_usd"], "budget_usd": str(engine.BUDGET),
               "prior_unresolved_reservation_usd": str(engine.PRIOR_UNRESOLVED_RESERVATION),
               "total_testing_budget_usd": str(engine.TOTAL_TESTING_BUDGET),
               "cumulative_reservation_consumed_usd": result["cumulative_reservation_consumed_usd"],
               "planned_review_requests": engine.MAX_REVIEW_GENERATIONS, "max_generation_requests": engine.MAX_GENERATIONS,
               "provider_billed_amount_usd": None, "billing_guarantee": "NONE_PLANNING_ENVELOPE_ONLY",
               "live_ready": False, "target_code_executed": False, "confirmed_vulnerabilities": 0,
               "claim_support_adjudicated": False, "private_report_sha256": engine.sha(engine.canonical(report) + b"\n")}
    engine.write_new(output_dir / "summary.json", engine.canonical(summary) + b"\n", immutable=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preparation", type=Path, default=ROOT / "docs/repo-api-pilot/CONTROL-PREPARATION-v1.json")
    parser.add_argument("--schema", type=Path, default=ROOT / "docs/repo-api-pilot/response.schema.json")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--launch", type=Path)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--inspect-ledger", type=Path)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.inspect_ledger:
            if args.live:
                raise engine.SmokeError("INSPECTION_CANNOT_GENERATE")
            summary = inspect_ledger(args.inspect_ledger)
        else:
            if args.output_dir is None:
                raise engine.SmokeError("LOCAL_PATHS_REQUIRED")
            summary = run_controls(args.preparation, args.schema, args.output_dir, live=args.live, launch_path=args.launch)
        print(json.dumps(summary, sort_keys=True))
        return 2 if summary["status"] == "INCONCLUSIVE" else 0
    except Exception as error:
        code = error.code if isinstance(error, engine.SmokeError) else "LOCAL_OPERATION_REJECTED"
        print(json.dumps({"status": "INCONCLUSIVE", "reason_code": code, "retry_permitted": False}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
