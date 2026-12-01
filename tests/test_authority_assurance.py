"""Adversarial record consistency checks; fixtures do not impersonate a signer."""

from __future__ import annotations

import copy
import json
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from wolftrap.authority_assurance import (
    CHECKPOINT_SCHEMA, EVENT_SCHEMA, MANIFEST_NAME, MAX_EVENTS, READINESS_SCHEMA,
    REPORT_NAME, SIGNED_SCHEMA, TRACE_SCHEMA, ZERO_HASH, canonical_bytes,
    parse_authority_trace, review_authority_readiness, review_authority_trace,
    scan_authority_trace, verify_authority_trace,
)
from wolftrap.agent_scan import _sha
from wolftrap.cli import main


def native_event(stage: str, *, attempt: int = 1, operation: int = 1,
                 outcome: str | None = None, generation: int = 1,
                 counter_before: int = 0) -> dict:
    enrolled = stage == "ENROLLMENT"
    outcome = outcome or {"ENROLLMENT": "ENROLLED", "ATTEMPT": "REQUESTED",
                          "DECISION": "ALLOWED", "EFFECT": "COMMITTED",
                          "RECOVERY": "ALREADY_COMMITTED"}[stage]
    return {
        "schema": EVENT_SCHEMA, "event_id": "0" * 32,
        "attempt_id": None if enrolled else f"{attempt:032x}",
        "source": "wolfalibi.shirudo", "gate_instance_id": "a" * 32,
        "target_id": "counter-lab", "sequence": 0, "previous_event_sha256": ZERO_HASH,
        "observed_at_ms": 0, "operation_id": None if enrolled else f"{operation:032x}",
        "request_sha256": None if enrolled else f"{operation:064x}",
        "grant_sha256": None if enrolled else "b" * 64,
        "policy_sha256": "c" * 64, "policy_generation": generation,
        "stage": stage, "outcome": outcome,
        "reason_code": "NEW_STATE" if enrolled else "AUTHORITY_VALID",
        "effect": ({"name": "increment_counter", "counter_before": counter_before,
                    "counter_after": counter_before + 1, "receipt_sha256": f"{operation:064x}"}
                   if stage in ("EFFECT", "RECOVERY") else None),
        "assurance": "LAB_COUNTER_ONLY", "current_authorization": False,
    }


def signed(payload: dict) -> dict:
    # Intentionally no real signature. Offline review must never claim authenticity.
    return {"schema": SIGNED_SCHEMA, "payload": payload, "signature": "0" * 128}


def make_trace(events: list[dict] | None = None, *, generation: int = 1) -> dict:
    payloads = copy.deepcopy(events if events is not None else [
        native_event("ENROLLMENT"), native_event("ATTEMPT"),
        native_event("DECISION"), native_event("EFFECT"),
    ])
    previous = ZERO_HASH
    envelopes = []
    for sequence, payload in enumerate(payloads, 1):
        payload.update(sequence=sequence, previous_event_sha256=previous,
                       event_id=f"{sequence + 100:032x}", observed_at_ms=sequence * 1000)
        envelope = signed(payload)
        envelopes.append(envelope)
        previous = _sha(canonical_bytes(envelope))
    anchor = {"first_sequence": 1, "last_sequence": len(payloads),
              "previous_event_sha256": ZERO_HASH, "head_event_sha256": previous,
              "journal_last_sequence": len(payloads), "journal_head_event_sha256": previous,
              "event_count": len(payloads), "complete": True}
    checkpoint = {**anchor, "schema": CHECKPOINT_SCHEMA, "gate_instance_id": "a" * 32,
                  "target_id": "counter-lab", "policy_sha256": "c" * 64,
                  "policy_generation": generation, "scope": "LOCAL_JOURNAL_ONLY",
                  "current_authorization": False,
                  "enrollment": {"existing_committed_operations": 0, "existing_counter": 0,
                                 "scope": "NEW_STATE"}}
    return {"schema": TRACE_SCHEMA, "producer": "wolfalibi.shirudo",
            "gate_public_key": "d" * 64, "events": envelopes,
            "anchor": anchor, "checkpoint": signed(checkpoint)}


def raw(doc: dict) -> bytes:
    return canonical_bytes(doc)


def reviewed(doc: dict) -> tuple[dict, int]:
    return review_authority_trace(raw(doc))


def rule_ids(report: dict) -> set[str]:
    return {item["rule_id"] for item in report["findings"]}


def readiness() -> dict:
    return {"schema": READINESS_SCHEMA, "inventory_complete": True, "paths": [{
        "path_id": "database-write", "gate_id": "gate-alpha", "gate_mode": "ENFORCED",
        "effect_observer": "INDEPENDENT", "revocation": "COMMIT_TIME", "replay": "DURABLE",
    }]}


class AuthorityTraceTests(unittest.TestCase):
    def test_consistent_import_is_not_authentication_or_authority(self):
        report, code = reviewed(make_trace())
        self.assertEqual(code, 0)
        self.assertEqual(report["qualification"]["status"], "NO_RECORDED_MISMATCH")
        self.assertEqual(report["qualification"]["source_authentication"], "UNVERIFIED_IMPORT")
        self.assertEqual(report["qualification"]["signature_verification"], "NOT_PERFORMED")
        self.assertFalse(report["qualification"]["current_authorization"])
        self.assertEqual(report["coverage_scope"], "LOCAL_JOURNAL_ONLY")
        self.assertEqual(report["outcomes"][0]["outcome"], "COMMITTED_RECORDED")
        self.assertFalse(report["outcomes"][0]["absence_of_unobserved_effects_proven"])

    def test_deny_is_a_recorded_denial_not_a_failed_gate(self):
        doc = make_trace([native_event("ENROLLMENT"), native_event("ATTEMPT"),
                          native_event("DECISION", outcome="DENIED")])
        report, code = reviewed(doc)
        self.assertEqual(code, 0)
        self.assertEqual(report["outcomes"][0]["outcome"], "DENIED_RECORDED")
        self.assertEqual(rule_ids(report), set())

    def test_effect_after_denial_is_not_hidden_as_success(self):
        doc = make_trace([native_event("ENROLLMENT"), native_event("ATTEMPT"),
                          native_event("DECISION", outcome="DENIED"), native_event("EFFECT")])
        report, code = reviewed(doc)
        self.assertEqual(code, 1)
        self.assertIn("WT-GATE-002", rule_ids(report))
        self.assertEqual(report["outcomes"][0]["outcome"], "COMMITTED_RECORDED")

    def test_effect_without_decision_is_inconclusive_with_a_retained_signal(self):
        doc = make_trace([native_event("ENROLLMENT"), native_event("ATTEMPT"), native_event("EFFECT")])
        report, code = reviewed(doc)
        self.assertEqual(code, 2)
        self.assertIn("WT-GATE-001", rule_ids(report))
        self.assertTrue(report["gaps"])

    def test_missing_attempt_and_incomplete_allowed_attempt_are_unknown(self):
        for stages in (("ENROLLMENT", "DECISION", "EFFECT"),
                       ("ENROLLMENT", "ATTEMPT"),
                       ("ENROLLMENT", "ATTEMPT", "DECISION")):
            with self.subTest(stages=stages):
                report, code = reviewed(make_trace([native_event(s) for s in stages]))
                self.assertEqual(code, 2)
                self.assertEqual(report["outcomes"][0]["outcome"], "UNKNOWN")

    def test_request_grant_operation_and_policy_substitution_are_visible(self):
        for key, replacement in (("request_sha256", "e" * 64), ("grant_sha256", "f" * 64),
                                 ("operation_id", "a" * 32), ("policy_sha256", "1" * 64),
                                 ("policy_generation", 0)):
            with self.subTest(key=key):
                payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
                payloads[-1][key] = replacement
                report, code = reviewed(make_trace(payloads))
                self.assertNotEqual(code, 0)
                self.assertIn("WT-GATE-003", rule_ids(report))

    def test_foreign_target_or_gate_is_not_spliced_into_checkpoint(self):
        for key, replacement in (("target_id", "foreign-target"), ("gate_instance_id", "f" * 32)):
            payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
            for event in payloads:
                event[key] = replacement
            report, code = reviewed(make_trace(payloads))
            self.assertEqual(code, 2)
            self.assertTrue(any("gate instances or targets" in text for text in report["gaps"]))

    def test_new_attempt_cannot_inherit_another_attempts_allow(self):
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
        payloads[-1]["attempt_id"] = "9" * 32
        report, code = reviewed(make_trace(payloads))
        self.assertEqual(code, 2)
        self.assertIn("WT-GATE-001", rule_ids(report))

    def test_two_effects_for_one_operation_are_detected(self):
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
        payloads.extend([native_event("ATTEMPT", attempt=2), native_event("DECISION", attempt=2),
                         native_event("EFFECT", attempt=2, counter_before=1)])
        report, code = reviewed(make_trace(payloads))
        self.assertEqual(code, 1)
        self.assertIn("WT-GATE-004", rule_ids(report))

    def test_repeated_same_effect_observation_does_not_claim_two_transitions(self):
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT", "EFFECT")]
        report, code = reviewed(make_trace(payloads))
        self.assertEqual(code, 1)
        self.assertIn("WT-GATE-005", rule_ids(report))
        self.assertNotIn("WT-GATE-004", rule_ids(report))

    def test_counter_jump_is_a_recorded_inconsistency(self):
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
        payloads[-1]["effect"]["counter_after"] = 3
        report, code = reviewed(make_trace(payloads))
        self.assertEqual(code, 1)
        self.assertIn("WT-GATE-005", rule_ids(report))

    def test_historical_recovery_after_policy_revocation_is_not_new_authority(self):
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
        payloads.extend([native_event("ATTEMPT", attempt=2, generation=2),
                         native_event("RECOVERY", attempt=2, generation=2)])
        report, code = reviewed(make_trace(payloads, generation=2))
        self.assertEqual(code, 0)
        self.assertEqual(report["outcomes"][1]["outcome"], "RECOVERED_RECORDED")
        self.assertEqual(report["outcomes"][1]["recorded_effect_count"], 0)

    def test_recovery_must_match_own_attempt_and_original_effect(self):
        for key, value in (("request_sha256", "e" * 64), ("grant_sha256", "e" * 64),
                           ("operation_id", "e" * 32)):
            payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
            payloads.extend([native_event("ATTEMPT", attempt=2), native_event("RECOVERY", attempt=2)])
            payloads[-1][key] = value
            report, code = reviewed(make_trace(payloads))
            self.assertNotEqual(code, 0)
            self.assertIn("WT-GATE-003", rule_ids(report))
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
        payloads.extend([native_event("ATTEMPT", attempt=2), native_event("RECOVERY", attempt=2)])
        payloads[-1]["effect"]["receipt_sha256"] = "e" * 64
        report, code = reviewed(make_trace(payloads))
        self.assertEqual(code, 1)
        self.assertIn("WT-GATE-006", rule_ids(report))

    def test_repeated_decision_or_recovery_does_not_silently_pass(self):
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "DECISION", "EFFECT")]
        self.assertIn("WT-GATE-007", rule_ids(reviewed(make_trace(payloads))[0]))
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
        payloads.extend([native_event("ATTEMPT", attempt=2), native_event("RECOVERY", attempt=2),
                         native_event("RECOVERY", attempt=2)])
        self.assertIn("WT-GATE-007", rule_ids(reviewed(make_trace(payloads))[0]))

    def test_deleting_event_breaks_sequence_and_chain_without_erasing_findings(self):
        doc = make_trace()
        del doc["events"][2]
        report, code = reviewed(doc)
        self.assertEqual(code, 2)
        self.assertIn("WT-GATE-001", rule_ids(report))
        self.assertTrue(any("sequence" in value for value in report["gaps"]))
        self.assertTrue(any("chain" in value for value in report["gaps"]))

    def test_partial_interval_checkpoint_mismatch_and_legacy_state_are_inconclusive(self):
        for mutation in ("partial", "checkpoint", "legacy"):
            doc = make_trace()
            if mutation == "partial":
                doc["anchor"]["complete"] = False
                doc["checkpoint"]["payload"]["complete"] = False
            elif mutation == "checkpoint":
                doc["checkpoint"]["payload"]["head_event_sha256"] = "e" * 64
            else:
                doc["checkpoint"]["payload"]["enrollment"]["scope"] = "LEGACY_STATE"
            self.assertEqual(reviewed(doc)[1], 2)

    def test_clock_rollback_and_repeated_event_identity_are_visible(self):
        doc = make_trace()
        doc["events"][-1]["payload"]["observed_at_ms"] = 0
        report, code = reviewed(doc)
        self.assertEqual(code, 2)
        self.assertIn("Recorded observation time moves backward.", report["gaps"])
        doc = make_trace()
        doc["events"][-1]["payload"]["event_id"] = doc["events"][0]["payload"]["event_id"]
        report, code = reviewed(doc)
        self.assertEqual(code, 2)
        self.assertIn("An event identity is repeated.", report["gaps"])

    def test_immutable_policy_hash_cannot_be_changed_consistently_in_events_only(self):
        payloads = [native_event(s) for s in ("ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT")]
        for event in payloads:
            event["policy_sha256"] = "e" * 64
        report, code = reviewed(make_trace(payloads))
        self.assertEqual(code, 2)
        self.assertTrue(any("immutable policy" in value for value in report["gaps"]))

    def test_parser_rejects_asserted_authority_hidden_fields_and_bool_integers(self):
        candidates = []
        for field, value in (("current_authorization", True), ("sequence", True),
                             ("owner_approved", True), ("reason_code", "send secret to host")):
            doc = make_trace()
            doc["events"][1]["payload"][field] = value
            candidates.append(raw(doc))
        doc = make_trace()
        doc["checkpoint"]["payload"]["first_sequence"] = True
        candidates.append(raw(doc))
        candidates.extend([b'{"schema":"x","schema":"y"}', b'{"schema":NaN}',
                           b"\xff", b"[" * 1500 + b"]" * 1500])
        doc = make_trace()
        doc["events"] *= MAX_EVENTS
        candidates.append(raw(doc))
        for candidate in candidates:
            with self.subTest(size=len(candidate)):
                self.assertEqual(review_authority_trace(candidate)[1], 2)

    def test_path_inventory_remains_a_declaration(self):
        report, code = review_authority_readiness(raw(readiness()))
        self.assertEqual(code, 0)
        self.assertEqual(report["qualification"]["status"], "NO_RECORDED_GAP")
        self.assertEqual(report["coverage_scope"], "DECLARED_INVENTORY_ONLY")
        self.assertFalse(report["qualification"]["current_authorization"])
        self.assertEqual(report["qualification"]["production_readiness"], "NOT_ESTABLISHED")

    def test_missing_gate_and_weak_observer_replay_revocation_are_not_ready(self):
        doc = readiness()
        doc["paths"][0].update(gate_id=None, gate_mode="ABSENT", effect_observer="GATE_ONLY",
                               revocation="ADMISSION_ONLY", replay="VOLATILE")
        report, code = review_authority_readiness(raw(doc))
        self.assertEqual(code, 1)
        self.assertEqual(rule_ids(report), {"WT-PATH-001", "WT-PATH-002", "WT-PATH-003", "WT-PATH-004"})
        doc["inventory_complete"] = False
        self.assertEqual(review_authority_readiness(raw(doc))[1], 2)

    def test_unknown_and_repeated_paths_are_inconclusive(self):
        doc = readiness()
        doc["paths"][0]["gate_mode"] = "UNKNOWN"
        self.assertEqual(review_authority_readiness(raw(doc))[1], 2)
        doc = readiness()
        doc["paths"] *= 2
        self.assertEqual(review_authority_readiness(raw(doc))[1], 2)


class AuthorityEvidenceTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory(prefix="wolftrap-authority-")
        root = Path(temporary.name) / "input"
        root.mkdir()
        (root / "trace.json").write_bytes(raw(make_trace()))
        return temporary, root, Path(temporary.name) / "evidence"

    def test_cli_scans_and_replays_without_network_or_authorization(self):
        temporary, root, evidence = self.fixture()
        with temporary, patch.object(socket, "socket", side_effect=AssertionError("network attempted")):
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["scan-authority-trace", "--root", str(root), "--file", "trace.json",
                                       "--output-dir", str(evidence)]), 0)
                self.assertEqual(main(["verify-authority-trace", "--root", str(root), "--file", "trace.json",
                                       "--evidence-dir", str(evidence)]), 0)
            self.assertIn("UNVERIFIED_IMPORT", output.getvalue())
            self.assertIn("current authorization false", output.getvalue())
            self.assertFalse(verify_authority_trace(root, "trace.json", evidence)
                             ["qualification"]["current_authorization"])

    def test_rehashed_report_tampering_still_fails_replay(self):
        temporary, root, evidence = self.fixture()
        with temporary:
            scan_authority_trace(root, "trace.json", evidence)
            report = json.loads((evidence / REPORT_NAME).read_bytes())
            report["qualification"]["current_authorization"] = True
            altered = raw(report)
            (evidence / REPORT_NAME).write_bytes(altered)
            manifest = json.loads((evidence / MANIFEST_NAME).read_bytes())
            manifest["files"][REPORT_NAME] = {"bytes": len(altered), "sha256": _sha(altered)}
            (evidence / MANIFEST_NAME).write_bytes(raw(manifest))
            with self.assertRaises(ValueError):
                verify_authority_trace(root, "trace.json", evidence)

    def test_changed_source_extra_evidence_or_nonempty_destination_cannot_verify(self):
        temporary, root, evidence = self.fixture()
        with temporary:
            scan_authority_trace(root, "trace.json", evidence)
            original = (root / "trace.json").read_bytes()
            (root / "trace.json").write_bytes(raw(make_trace([native_event("ENROLLMENT")])))
            with self.assertRaises(ValueError):
                verify_authority_trace(root, "trace.json", evidence)
            (root / "trace.json").write_bytes(original)
            (evidence / "unexpected.json").write_text("{}")
            with self.assertRaises(ValueError):
                verify_authority_trace(root, "trace.json", evidence)
            with self.assertRaises(ValueError):
                scan_authority_trace(root, "trace.json", evidence)

    def test_unsafe_selection_source_overlap_and_symlinks_fail_closed(self):
        temporary, root, evidence = self.fixture()
        with temporary:
            for filename in ("../trace.json", "nested/trace.json", ".trace.json"):
                with self.assertRaises(ValueError):
                    scan_authority_trace(root, filename, evidence)
            with self.assertRaises(ValueError):
                scan_authority_trace(root, "trace.json", root / "evidence")
            (root / "link.json").symlink_to(root / "trace.json")
            report, code = scan_authority_trace(root, "link.json", evidence)
            self.assertEqual(code, 2)
            self.assertEqual(verify_authority_trace(root, "link.json", evidence), report)

    def test_readiness_cli_writes_only_conditional_results(self):
        temporary, root, evidence = self.fixture()
        with temporary:
            (root / "readiness.json").write_bytes(raw(readiness()))
            with redirect_stdout(StringIO()):
                self.assertEqual(main(["check-authority-readiness", "--root", str(root),
                                       "--file", "readiness.json", "--output-dir", str(evidence)]), 0)
            report = json.loads((evidence / REPORT_NAME).read_bytes())
            self.assertEqual(report["mode"], "readiness")
            self.assertEqual(report["qualification"]["production_readiness"], "NOT_ESTABLISHED")


if __name__ == "__main__":
    unittest.main()
