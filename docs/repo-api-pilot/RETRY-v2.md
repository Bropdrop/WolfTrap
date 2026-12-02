# Repository API trial: fresh v2 run

Status: **COMPLETE_SMOKE_ONLY**. The probe and all six reviews completed;
see [RESULTS-v2.md](RESULTS-v2.md) for accounting and provisional adjudication.

The owner confirmed that the newly created `OPENAI_API_KEY` is now saved in
the WolfTrap repository's Actions secrets, and explicitly authorized a total
testing ceiling of **USD 20**. The first attempt's result remains in
[RESULTS.md](RESULTS.md); its launch and permanent claim are preserved.

## Accounting

[ACCOUNTING-v2.json](ACCOUNTING-v2.json) carries the earlier unresolved
**$0.2252625 reservation** forward. This is a retained planning reservation,
not a verified provider charge. The new run's remaining allocation is
**$19.7747375**. No provider billing reconciliation has been performed.

The actual v2 plan is bounded to **seven generation attempts**: one readiness
probe and six source reviews. The probe is capped at 1,000 input and 256 output
tokens. Each review keeps the original 100,000 input and 8,000 output token
caps. At the fixed conservative $2.50/$5 per million input/output rates, all
seven maximum reservations total **$1.74378**. Including the old retained
reservation gives **$1.9690425**, below the total ceiling. Unused allowance
remains available for separately recorded experiments; it is not a target
to exhaust.

## Sequence and comparison

First count, reserve, send and validate a tiny fixed readiness request. Any
failure stops the run without sending repository review generations. If it
succeeds, count the complete six review requests and run the original seeded
paired comparison: model only versus the same model with WolfTrap's static
report. Source selections, scanner runtime, review schema and review payloads
remain those already frozen in PREPARATION.json and SMOKE-INPUTS.json.

The three selected source sets cover Aider, smolagents and MCP's filesystem
server. They include 18 complete files, not complete repositories. Target
source remains data: no target checkout hooks, installs, imports or execution.
Prompt text or static findings cannot grant tools or change spending settings.

Probe success is reported separately from completed repository reviews. A
mechanically valid response verifies structure, identity, citation bounds,
usage and consistency; its claims still require source-based adjudication.
No successful response by itself establishes vulnerability accuracy or live
action-gate effectiveness.

## One-use activation

Prepared code is committed before activation. The sole activation is a
separate commit adding `docs/repo-api-pilot/LAUNCH-v2.json`, with the exact
seven-field contract and an expected parent equal to that prepared head.
The fixed run ID is `wolftrap-repo-api-smoke-2026-12-01-v2`, the maximum
generation count is 7, and the exact budget string is `19.7747375`.

The claim job creates only
`refs/heads/research/api-smoke-claim-2026-12-01-v2` at the activation commit.
An existing claim, rerun attempt, ambiguous create response, or mismatched
parent/content/hash stops execution. The previous v1 claim is never reset.
The paid job remains read-only, with the API credential scoped to its live
step. There are no automatic retries or fallback models.

Detailed evidence is encrypted to the existing owner certificate. Public
artifacts expose only a validated aggregate summary and encrypted archive.
Provider diagnostic identifiers remain private. The run will be inspected,
its ledger verified, and its claims checked before reporting effectiveness.

## Follow-up decision

If the paired repository reviews complete, adjudicate concrete disagreements
against the frozen source. Use subsequent spending only for a defined
question, such as recognition of safe controls, coverage limits or inert
prompt injection. Carry every prior reservation into the next experiment's
accounting and preserve a fresh claim identity. The 12 excerpt packets in the
larger plan must not be paired with static conclusions drawn from source the
model did not receive. No changes are merged or released by this trial.
