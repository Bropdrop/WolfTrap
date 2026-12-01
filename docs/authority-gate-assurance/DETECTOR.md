# Authority boundary review

This increment reviews a bounded WolfAlibi lab journal and a separately supplied
inventory of protected paths. It does not observe a live machine, authenticate a
JSON producer, or authorize an operation. A consistent imported journal can
still be fabricated or omit activity outside its observer.

## Commands

Choose an authorized local input directory and a simple JSON filename. Write
results into a new or empty directory outside the input tree.

```sh
wolftrap scan-authority-trace --root /path/to/input --file authority-trace.json \
  --output-dir /path/to/new/review
wolftrap verify-authority-trace --root /path/to/input --file authority-trace.json \
  --evidence-dir /path/to/new/review
wolftrap check-authority-readiness --root /path/to/input --file readiness.json \
  --output-dir /path/to/new/readiness-review
```

Each review creates `authority-assurance.json`, `authority-assurance.md` and
`authority-assurance.manifest.json`. The manifest is written last and binds
the exact report bytes. Replay regenerates the report from the selected input,
compares every byte and requires the complete, closed evidence inventory.
Changing a report and updating its manifest cannot make it pass replay.

The pure Python API is `review_authority_trace(raw: bytes)`, returning
`(report, exit_code)`. `review_authority_readiness(raw: bytes)` has the same
return shape. Neither function opens files or makes network requests.

| Review result | Exit | Meaning |
| --- | --- | --- |
| `NO_RECORDED_MISMATCH` | 0 | The supported journal records are structurally consistent within the declared local interval. |
| `NO_RECORDED_GAP` | 0 | The caller's declared path inventory contains no modeled gap. Actual enforcement has not been inspected. |
| `REVIEW_REQUIRED` | 1 | A recorded inconsistency or declared path gap needs review. |
| `INCONCLUSIVE` | 2 | Evidence is missing, partial, contradictory, malformed, unsafe or outside supported bounds. Existing findings remain visible when the input is structurally readable. |

`verify-authority-trace` returns zero for an exact replay even when the saved
assessment is `INCONCLUSIVE` or `REVIEW_REQUIRED`. It prints `REPLAY_CONSISTENT`
and the assessment status. Replay does not promote the assessment's verdict.
No review result is a permission token, release approval or security certificate.

## Native journal input

The importer accepts `wolf.authority-gate.trace.v1`, produced by
`Gate.export_authority_trace` in the WolfAlibi lab counter profile. It requires
the exact signed-record envelope and payload schemas rather than accepting
arbitrary event dictionaries. The shared contract records the full fields.

The supported stages are:

| Stage | Outcome | Interpretation |
| --- | --- | --- |
| `ENROLLMENT` | `ENROLLED` | The local journal begins, with a declared new or legacy-state baseline. |
| `ATTEMPT` | `REQUESTED` | An attempt was recorded; it does not establish authorization or effect. |
| `DECISION` | `ALLOWED` or `DENIED` | The local gate recorded a decision for that attempt. |
| `EFFECT` | `COMMITTED` | The local gate recorded one counter transition and receipt digest. |
| `RECOVERY` | `ALREADY_COMMITTED` | A historical receipt was returned. This is not a new effect or fresh authority. |

The importer checks consecutive sequence numbers, unique event identifiers,
the previous-event SHA-256 chain, the declared tail, the checkpoint/anchor
agreement, a matching enrollment, gate and target consistency, observation-time
rollback and the native gate's immutable policy hash. An event generation may
not exceed the current checkpoint generation. Generations need not be equal
throughout a journal: policy revocation advances the generation, and each
attempt retains its original generation across its events.

`attempt_id` binds one request to its decision and effect. Request, grant,
operation, policy, generation, gate and target observations must agree across
the supported phases. A denial is not itself a detector failure. A recorded
effect after a denial is a discrepancy. An effect with no decision also leaves
an evidence gap; the importer cannot determine whether the gate was bypassed
or its record was lost.

Recovery must match its own attempt and a prior operation's effect and receipt.
The comparison with the old effect permits a different current policy
generation. An exact retry after expiry or revocation may legitimately return
the original receipt without producing another counter transition.

The report lists per-attempt outcomes: `DENIED_RECORDED`,
`COMMITTED_RECORDED`, `RECOVERED_RECORDED` or `UNKNOWN`, and separately records
whether an attempt was observed and how many effect records were present.
An allowed request without a terminal observation stays `UNKNOWN` and makes
the overall assessment `INCONCLUSIVE`. No outcome proves absence of effects
outside the supplied journal.

## Diagnostic rules

| Rule | Recorded discrepancy |
| --- | --- |
| `WT-GATE-001` | Effect lacks a preceding allowed decision for the same attempt. |
| `WT-GATE-002` | Effect follows that attempt's denial. |
| `WT-GATE-003` | Allowed decision, effect or recovery substitutes a recorded binding. |
| `WT-GATE-004` | One operation has distinct recorded counter transitions. |
| `WT-GATE-005` | Counter increment/continuity or repeated effect observations are inconsistent. |
| `WT-GATE-006` | Historical recovery contradicts the prior effect and receipt. |
| `WT-GATE-007` | Attempt, decision or recovery records are repeated or occur in an unsupported order. |

Two identical effect records are not described as proven double execution.
They produce an inconsistent-observation finding. Distinct transitions for one
operation produce the multiple-transition rule. Both remain claims about the
imported records, not independently authenticated writes.

## Declared path inventory

The `check-authority-readiness` command accepts this separate schema:

```json
{
  "schema": "wolf.authority-readiness/v1",
  "inventory_complete": false,
  "paths": [
    {
      "path_id": "counter-write",
      "gate_id": "counter-gate",
      "gate_mode": "ENFORCED",
      "effect_observer": "GATE_ONLY",
      "revocation": "COMMIT_TIME",
      "replay": "DURABLE"
    }
  ]
}
```

This example remains `INCONCLUSIVE` because its inventory is declared
incomplete. It also reports the lack of an independent effect observer.
The native local gate journal is not an independently controlled observer.

| Field | Supported values | Recorded gap |
| --- | --- | --- |
| `gate_mode` | `ENFORCED`, `ADVISORY`, `ABSENT`, `UNKNOWN` | `WT-PATH-001` for a declared advisory/absent gate or missing gate identity. |
| `effect_observer` | `INDEPENDENT`, `GATE_ONLY`, `NONE`, `UNKNOWN` | `WT-PATH-002` unless independent observation is declared. |
| `revocation` | `COMMIT_TIME`, `ADMISSION_ONLY`, `NONE`, `UNKNOWN` | `WT-PATH-003` unless a final commit-time check is declared. |
| `replay` | `DURABLE`, `VOLATILE`, `NONE`, `UNKNOWN` | `WT-PATH-004` unless durable replay state is declared. |

An `UNKNOWN` value or incomplete inventory makes the result `INCONCLUSIVE`.
Declarations of independence, complete coverage and enforcement are not
verified. Supplying favorable values can produce `NO_RECORDED_GAP`; it cannot
produce authenticated readiness or authorize a release.

## Trust and collection boundaries

Every report retains `source_authentication: UNVERIFIED_IMPORT`,
`signature_verification: NOT_PERFORMED`, `current_authorization: false` and
`production_readiness: NOT_ESTABLISHED`. Signature strings are bounded and
schema-checked, but this standard-library importer does not perform Ed25519
verification. The public key carried in the same file is not an independent
trust anchor. The native producer may verify signatures against its separately
configured key; that is a distinct result and is not inherited by this importer.

The chain can reveal a removed record relative to the supplied checkpoint.
An attacker able to replace the entire file can replace the chain, checkpoint
and supplied key together. External checkpoint custody and independent signer
verification are still required to establish more than consistency.

`complete: true` means only that the producer declares a full **local journal**
interval. It does not establish all protected paths, complete host visibility,
independent effect custody, data-access history, network destinations, external
transfers, or attacker identity. Legacy-state enrollment is inconclusive for
historical activity. Delegation scope and plaintext action/resource semantics
are not evaluated by this digest-only counter profile.

## Bounds and validation

Input is limited to 2 MiB, 1,024 native events or 64 declared paths. Unknown
fields, duplicate JSON keys, non-finite values, booleans used as integers,
invalid identifiers and unsupported stages fail closed. Inputs are local
regular files opened using descriptor-relative no-symlink traversal. Output
must be a fresh or empty directory outside the input tree. Protected parent
directories and the local OS remain trusted during file access.

Focused tests cover denial versus effect, missing observations, binding
substitution, cross-attempt splicing, duplicate transitions, generation-changing
recovery, chain/checkpoint gaps, hostile imports, file confinement, rehashed
report tampering and no-network CLI behavior. The fixtures deliberately use
non-authentic signature bytes to test that consistency is never mislabeled as
source authentication. The cross-repository qualification separately checks
real lab signatures against a previously selected test key.

This increment adds review and evidence plumbing. Genuine system telemetry,
independent collectors, an externally held checkpoint, incident completeness
and production authority enforcement require separate work and qualification.
