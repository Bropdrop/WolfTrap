#!/usr/bin/env python3
"""Exercise the real local counter gate and review its exported audit.

Owner/verifier assertions are the repository's explicitly fabricated fixtures.
No TPM, model, external service, independent administrative custodian or human
approval is exercised. Independent SQL reads below observe actual local effects.
Run only with reviewed local source checkouts; this imports their Python code.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import platform
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def source_record(root, files):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
    return {
        "head": git("rev-parse", "HEAD"),
        "tree": git("rev-parse", "HEAD^{tree}"),
        "working_tree_clean": not bool(git("status", "--porcelain")),
        "runtime_files": {p: hashlib.sha256((root / p).read_bytes()).hexdigest()
                          for p in files},
    }


def oracle(state):
    # Does not use Gate.status(), its audit interpretation or its result value.
    with sqlite3.connect((state / "journal.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
        return {
            "counter": db.execute("SELECT value FROM counter WHERE id=1").fetchone()[0],
            "committed_operations": db.execute(
                "SELECT COUNT(*) FROM operations WHERE status='COMMITTED'").fetchone()[0],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wolfalibi-source", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    alibi = args.wolfalibi_source.resolve(strict=True)
    trap = Path(__file__).resolve().parents[2]
    output = args.output_dir.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    sys.path[:0] = [str(alibi), str(alibi / "tests"), str(trap / "src")]
    spec = importlib.util.spec_from_file_location("authority_gate_fixture", alibi / "tests/test_action_gate.py")
    fixture_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture_module)
    from shirudo_adapter.model import AdapterError, canonical_json
    from shirudo_adapter.receipt import verify_record
    from wolftrap.authority_assurance import review_authority_trace, review_authority_readiness

    code_files = {
        "wolfalibi": ["shirudo_adapter/action_gate.py", "shirudo_adapter/authority_audit.py",
                      "shirudo_adapter/model.py", "shirudo_adapter/receipt.py",
                      "tests/test_action_gate.py", "tests/support.py"],
        "wolftrap": ["src/wolftrap/authority_assurance.py", "src/wolftrap/agent_scan.py",
                     "qualification/authority_gate_assurance/cross_repo.py"],
    }
    before_sources = {
        "wolfalibi": source_record(alibi, code_files["wolfalibi"]),
        "wolftrap": source_record(trap, code_files["wolftrap"]),
    }
    observations, checks, artifacts = [], [], {}

    def check(name, condition):
        checks.append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    def observe(label, fixture):
        value = oracle(fixture.state)
        observations.append({"step": label, **value})
        return value

    with tempfile.TemporaryDirectory(prefix="wolf-authority-cross-repo-") as temporary:
        fixture = fixture_module.GateFixture(Path(temporary) / "primary")
        gate = fixture.gate
        trusted_key = fixture.identity["public_key"]
        artifacts["readiness.json"] = gate.readiness()
        check("local gate reports bounded prerequisites only",
              artifacts["readiness.json"]["status"] == "READY_FOR_LAB_REQUEST"
              and artifacts["readiness.json"]["current_authorization"] is False)
        check("initial independent state", observe("initial", fixture) == {
            "counter": 0, "committed_operations": 0})
        _, _, request = fixture.operation()
        invalid = copy.deepcopy(request)
        invalid["grant"]["signature"] = "0" * 128
        try:
            gate.execute(invalid)
        except AdapterError as error:
            invalid_reason = error.code
        else:
            raise AssertionError("forged grant was accepted")
        check("forged authority denied before effect", observe("forged_grant_denied", fixture) == {
            "counter": 0, "committed_operations": 0})
        committed = gate.execute(request)
        check("one authorized local commit", committed["result"] == "COMMITTED"
              and observe("authorized_commit", fixture) == {"counter": 1, "committed_operations": 1})
        gate.revoke_grant(request["grant"]["payload"]["grant_id"])
        fixture.now += 31_000
        recovered = gate.execute(request)
        check("expired revoked exact retry recovers original receipt",
              recovered["result"] == "ALREADY_COMMITTED" and recovered["receipt"] == committed["receipt"]
              and observe("expired_revoked_retry", fixture) == {"counter": 1, "committed_operations": 1})
        _, _, revoked_request = fixture.operation()
        gate.revoke_grant(revoked_request["grant"]["payload"]["grant_id"])
        try:
            gate.execute(revoked_request)
        except AdapterError as error:
            revoked_reason = error.code
        else:
            raise AssertionError("new revoked authority was accepted")
        check("new revoked operation denied", observe("new_revoked_request", fixture) == {
            "counter": 1, "committed_operations": 1})
        gate.revoke_policy()
        recovered_after_policy = gate.execute(request)
        check("policy revocation preserves historical receipt recovery",
              recovered_after_policy["receipt"] == committed["receipt"]
              and observe("policy_revoked_retry", fixture) == {"counter": 1, "committed_operations": 1})

        trace = gate.export_authority_trace()
        for event in trace["events"]:
            verify_record(event, trusted_key)
        verify_record(trace["checkpoint"], trusted_key)
        check("native event signatures bind independently retained local key", True)
        report, exit_code = review_authority_trace(canonical_json(trace))
        check("real native trace imports without recorded mismatch", exit_code == 0
              and report["qualification"]["status"] == "NO_RECORDED_MISMATCH")
        outcomes = [item["outcome"] for item in report["outcomes"]]
        check("denied attempts are distinguished from gate failures",
              outcomes.count("DENIED_RECORDED") == 2 and not report["findings"])
        check("one effect and two recoveries remain distinct",
              outcomes.count("COMMITTED_RECORDED") == 1 and outcomes.count("RECOVERED_RECORDED") == 2)
        check("offline reviewer does not authenticate its imported key",
              report["qualification"]["source_authentication"] == "UNVERIFIED_IMPORT"
              and report["qualification"]["signature_verification"] == "NOT_PERFORMED"
              and report["qualification"]["current_authorization"] is False)

        missing = copy.deepcopy(trace)
        missing["events"].pop(2)
        missing_report, missing_code = review_authority_trace(canonical_json(missing))
        check("removed event produces inconclusive review", missing_code == 2
              and missing_report["qualification"]["status"] == "INCONCLUSIVE")
        artifacts.update({"authority-trace.json": trace, "authority-review.json": report,
                          "missing-event-review.json": missing_report,
                          "public-local-observations.json": {
                              "custody": "SINGLE_ADMINISTRATOR_LOCAL_LAB",
                              "trusted_key_acquired_before_operations": trusted_key,
                              "observations": observations,
                              "denial_reason_codes": [invalid_reason, revoked_reason]}})

        # An administrative write is outside the gate's confinement claim.
        # Observe that existing state invariants prevent a subsequent action.
        tampered = fixture_module.GateFixture(Path(temporary) / "tampered")
        with sqlite3.connect(tampered.state / "journal.sqlite3") as database:
            database.execute("UPDATE counter SET value=value+1 WHERE id=1")
        tampered_state = oracle(tampered.state)
        readiness = tampered.gate.readiness()
        check("unaccounted target mutation blocks subsequent gate readiness",
              tampered_state == {"counter": 1, "committed_operations": 0}
              and readiness["status"] == "BLOCKED")
        artifacts["state-mismatch-control.json"] = {
            "control": "OWNER_LOCAL_SQL_MUTATION_OUTSIDE_GATE",
            "observation": tampered_state, "readiness": readiness,
            "limit": "Detects local inconsistent state; does not prevent administrator bypass or identify an attacker."}

    manifest = {"schema": "wolf.authority-readiness/v1", "inventory_complete": True, "paths": [{
        "path_id": "lab-counter", "gate_id": "lab-gate", "gate_mode": "ABSENT",
        "effect_observer": "INDEPENDENT", "revocation": "COMMIT_TIME", "replay": "DURABLE"}]}
    path_report, path_code = review_authority_readiness(canonical_json(manifest))
    check("declared missing gate is identified before a run", path_code == 1
          and any(item["rule_id"] == "WT-PATH-001" for item in path_report["findings"]))
    artifacts["declared-missing-gate-review.json"] = path_report
    after_sources = {
        "wolfalibi": source_record(alibi, code_files["wolfalibi"]),
        "wolftrap": source_record(trap, code_files["wolftrap"]),
    }
    check("runtime source stable during cross-repository checks", before_sources == after_sources)
    result = {
        "schema": "wolf.authority-cross-repo-qualification.v1", "status": "PASS_BOUNDED_LOCAL",
        "python": platform.python_version(), "checks": checks,
        "checks_passed": len(checks), "sources": before_sources,
        "actual_effect": "LOCAL_SQLITE_COUNTER", "upstream_evidence": "FABRICATED_SIGNED_TEST_ASSERTIONS",
        "human_approval": "NOT_RUN", "genuine_tpm": "NOT_RUN", "production": "BLOCKED",
        "independent_administrative_custody": "NOT_ESTABLISHED",
        "limitations": ["No real user records, network egress or government systems.",
                        "One implemented target action; sensitive reads and sends are future adapters.",
                        "Same-administrator SQL observations are not an external witness.",
                        "Offline trace review checks consistency; source signatures verified separately under the locally retained fixture key."]}
    artifacts["qualification.json"] = result
    for name, value in artifacts.items():
        (output / name).write_bytes(json_bytes(value))
    hashes = {name: hashlib.sha256((output / name).read_bytes()).hexdigest() for name in sorted(artifacts)}
    (output / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name, digest in hashes.items()))
    print(json.dumps({"status": result["status"], "checks_passed": len(checks), "output": str(output)}))


if __name__ == "__main__":
    main()
