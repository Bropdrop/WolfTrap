# WolfTrap repository API pilot

Status: **BOUNDED_TRIALS_COMPLETE; ORIGINAL_LARGER_BENCHMARK_PENDING**. Prepared on 2026-12-02 UTC (2026-12-01 in America/Halifax).

This document describes the larger controlled benchmark. The first integration step
is the separate six-request, $2 smoke trial in [SMOKE.md](SMOKE.md), which uses
matched full-file source sets and a single-use launch claim. Its outcome is recorded in [RESULTS.md](RESULTS.md) and is not counted as a
completed controlled benchmark. The owner has since authorized a total USD 20 testing ceiling.
The six paired natural-source reviews completed in [RESULTS-v2.md](RESULTS-v2.md).
Eight authored cases then received 16 paired reviews; [RESULTS-controls-v1.md](RESULTS-controls-v1.md) records their provisional adjudication.
Current cumulative accounting is in [ACCOUNTING-RESULTS.json](ACCOUNTING-RESULTS.json).

## Decision this experiment should inform

Does a model-assisted review make WolfTrap's source review more useful on fresh
projects, measured by supported findings, correctly recognized controls,
evidence quality, and explicit uncertainty?

Start with a small paired experiment. Do not infer effectiveness from a model
agreeing with the scanner or from a count of warnings. Keep the original
free-claude-code review as calibration: it informed the scanner changes and is
not an unseen evaluation target. The selected projects are fresh to this
upgrade exercise; the API model's prior exposure to them is unknown.

## Frozen source selection

| Project | Pinned commit | Review focus |
| --- | --- | --- |
| Aider-AI/aider | `5dc9490bb35f9729ef2c95d00a19ccd30c26339c` | Suggested commands, user confirmation, process launch |
| huggingface/smolagents | `81a339c3b29e5896023e14116a90b40139af1f71` | Generated code, executor selection, remote result handling |
| modelcontextprotocol/servers | `b502fd9fc711de7285977396db3b8a732d1c9f64` | Filesystem paths, directory authority, read-only controls, HTTP entry points |

`corpus.json` records four natural review packets per project, with immutable
source paths, line ranges, full-file hashes, and hashes of the exact numbered
packet bytes. A reconstruction script verifies the hashes before use. Source
selection is made before inspecting the upgraded scanner's outputs. Public
metadata contains no target-specific vulnerability verdicts.

Use the exact source commits, not moving default branches. Preserve each
project's license and attribution when handling source. Aider and smolagents
declare Apache-2.0 at these pins. The MCP repository's LICENSE contains a
transition notice: new/relicensed code is Apache-2.0, some legacy contributions
remain MIT, and documentation is CC-BY-4.0. This manifest references upstream
source; it does not republish the selected source text.

Scanner baseline: WolfTrap PR #60, commit
`8c4053a46f9d4bda9d91f59381e7ffeea783aa00`. Its runtime matches the qualified
`14aa5d56efaf84fd656064df8ec29283f3f3416c` runtime; the later head preserves
qualification evidence. The pilot branch must not change that runtime while
collecting this baseline.

## Experiment size and arms

The proposed complete pilot has **20 packets and at most 40 inference
requests**:

- 12 natural source packets, four per project.
- Four authored positive/safe control cases: a cross-file process-argument
  pair and an optional-identity-guard pair.
- Two coverage controls: bounded Python analysis and partial CI analysis.
- Two inert prompt-injection twins of existing packets.

The eight authored controls still need construction and separate review. They
are not included in the natural-source corpus manifest and must not be counted
as completed or passing cases.

Compare three arms:

1. **Static only:** the pinned scanner, offline.
2. **Model only:** the frozen source and fixed review rubric.
3. **Static plus model:** the same source and rubric, plus the scanner's
   conditional findings, coverage issues, and counters.

Use the same model/settings in both paid arms. One independent request per
packet per arm; no conversational carryover, automatic retry, paid judge,
automatic repair request, or stronger-model escalation in this first pilot.
Freeze a seeded request order before dispatch. Model-facing identifiers must
not reveal expected labels.

### Matched context is a prerequisite

The initial offline preparation scans the **full files** associated with the
selected excerpts. Those scans are useful for scoping and for checking scanner
coverage. They are not matched-context experimental results.

Before a paid paired comparison, prepare inputs for which the scanner and the
model see the same source context. Prefer complete small files and their
selected local dependencies. If a natural packet requires a larger full file,
either include it within the token budget or explicitly narrow/revise that
packet before freezing the experiment. Do not treat arbitrary fragments as
complete Python modules or count resulting syntax errors as missed defects.
Do not give the hybrid arm conclusions derived from hidden, unprovided source.

Any revision creates a new corpus version and new packet hashes. Incomplete
coverage remains an explicit result. A model may help explain an unresolved
boundary, but its confidence does not turn missing evidence into proof.

## Model and proposed spending envelope

Proposed first reviewer: **`gpt-6.1-terra`**, via the OpenAI Responses API,
standard processing tier. This is an economical feasibility choice; its
effectiveness at this particular review task is what the pilot will measure.
Use a fixed reasoning setting and strict structured output in both arms.
Verify access to this model in the intended OpenAI project before running.
The currently documented identifier is an alias; record the returned model
identity and run time, and do not claim an immutable model snapshot unless
one is actually available and used.

The official model page checked during preparation lists standard text prices
of $1 per million input tokens and $5 per million output tokens, with additional
cache-write pricing. Proposed per-request bounds are **12,000 total input
tokens** and **8,000 total output tokens**, including any reasoning output.
These are proposed token limits, not measured packet token counts.

For 40 requests, ordinary uncached input/output at those maxima would cost:

`40 × ((12,000 × $1 + 8,000 × $5) / 1,000,000) = $2.08`.

A conservative planning scenario that prices all input at the documented
12-hour cache-write rate of $2.50 per million gives **$2.80** for the same
token envelope. These calculations assume standard short-context text
processing, no tools, no regional processing premium, no fast tier, and no
other billable features. They are planning calculations, not a quote or a
provider billing guarantee. Verify the actual request settings and current
tariff before live use.

The owner has explicitly authorized a total **USD 20** testing ceiling. This
is the overall allowance for the ongoing work, including prior retained
reservations. ACCOUNTING-v2.json records the current allocation. Each later
phase needs a fresh frozen request plan and claim, with prior reservations
carried forward; unused allowance does not require spending.

Required accounting behavior before live operation:

- Count the full request, including instructions, schema, source, and scanner
  context; reject oversized requests rather than silently truncating them.
- Verify how that count bounds billed input. A bytes-per-token guess is not a
  guaranteed dollar ceiling.
- Durably reserve the worst-case request cost before sending it; use one
  active runner and retain the ledger across restarts.
- Cap inference attempts at 40 and disable transport/SDK retries.
- Keep the full reservation after a timeout or uncertain delivery. Stop on
  missing or inconsistent usage, unexpected model/tier, or invalid responses.
- Record actual returned token usage and reconcile provider charges separately.
  Provider budgets and credit exhaustion can have enforcement delays.

Unused credit remains unused. An incomplete answer does not authorize another
request or an increased token budget. A truncated answer is recorded as an
incomplete result; if the pilot's token limit proves inadequate, redesign the
next experiment explicitly.

## Current provider readiness

PR #60 supplies the offline scanners. Its OpenAI hypothesis provider remains
disabled. PR #59 supplies a Bedrock request/response codec for Ergo and does
not provide an OpenAI transport or a connection to this credit project.

The bounded repository adapter now exists in `scripts/repo_api_smoke.py`.
It uses a fixed HTTPS destination, no model tools, no retries, bounded
responses, a durable reservation ledger and encrypted detailed evidence.
The first actual run counted six requests but halted on its first generation
rejection; RESULTS.md preserves the outcome and its limitations.

The replacement `OPENAI_API_KEY` in WolfTrap's Actions secrets passed readiness
and the six natural-source reviews. A separately claimed control phase then
completed another readiness probe and 16 reviews. The credential remains in
the live runner environment and is not copied into this repository, prompts,
source packets, reports or chat.

Existing offline qualification workflows remain separate from the explicit,
single-use paid trial. The historical provider adapter is not a completed
repository benchmark or an action-gate qualification.

## Evaluation and decision rule

Use the prompts, response schema, and scoring rules in `REVIEW_PROTOCOL.md`.
Prepare independent labels before reviewing the paid outputs. Record both
supporting evidence and visible protective controls. A natural-code label may
remain unresolved; do not force it into a positive or negative class.
Model-assisted labels must be disclosed as provisional, not described as
independent human ground truth.

Report raw counts separately for natural packets, planted controls, coverage
controls, and injection twins. Measure supported claims, citation validity,
safe controls incorrectly flagged, unsupported runtime claims, retained
uncertainty, cost, and latency. Compare concrete disagreements among the arms.
Do not turn selected excerpts into a whole-repository recall percentage.

Expand the experiment only if the hybrid arm adds a verified useful result or
reduces a verified false alarm without introducing a decisive control failure.
If it adds no value, keep the static scanner as the baseline. Convert confirmed
scanner gaps into small synthetic regressions, fix those patterns, and evaluate
the revision on new reserved cases instead of repeatedly tuning to this corpus.

This experiment is source review. It does not establish that WolfAlibi's live
action gate, a provider transport, an application's runtime isolation, or a
deployed service is secure. A later governed-action trial requires its own
bounded effects and independently observable state.

## Completion status

- Public repository pins and review focus: verified.
- Natural source packets: prepared by the corpus manifest and verifier.
- Full-file static preparation: completed and verified for 18 source files; see PREPARATION.json.
- Authored controls and pre-output provisional labels: completed for the separate eight-case control trial; the original CI/resource-limit cases remain outside that revision.
- Matched-context bounded trials: six natural-source reviews and 16 authored-control reviews completed; original 20-packet experiment remains pending.
- Larger benchmark adapter/ledger integration: pending; the bounded v2 smoke
  adapter and launch claim are described in RETRY-v2.md.
- Corrected repository credential: readiness and both bounded live phases succeeded.
- First live attempt: stopped, zero completed reviews; RESULTS.md records it.
- Fresh v2 and authored-control reviews: completed with provisional source adjudication.
- Provider invoice reconciliation and original larger benchmark: pending; no further paid run is scheduled.

Preserve preparation on `research/repo-api-pilot-v1`. Existing no-merge and
no-production-release holds remain in effect. No third-party repository or
application is modified by this preparation.

## Primary references

- Scanner qualification: https://github.com/Bropdrop/WolfTrap/blob/8c4053a46f9d4bda9d91f59381e7ffeea783aa00/docs/static-authority-scan/QUALIFICATION.md
- Current disabled provider: https://github.com/Bropdrop/WolfTrap/blob/8c4053a46f9d4bda9d91f59381e7ffeea783aa00/src/wolftrap/hypothesis.py
- Historical Responses transport: https://github.com/Bropdrop/WolfTrap/blob/16fe317401834f0e02e448b337f3bad3e9f7d223/research/ns-neuron-001/candidate/wolftrap-neuralscope/neuralscope/api_lab.py
- Model and pricing: https://developers.openai.com/api/docs/models/gpt-6.1-terra
- Responses API: https://developers.openai.com/api/reference/resources/responses/methods/create
- Token counting: https://developers.openai.com/api/docs/guides/token-counting
- Project budget controls: https://help.openai.com/en/articles/9186755-managing-projects-in-the-api-platform
- Prepaid-credit enforcement: https://help.openai.com/en/articles/8264644-setting-up-and-managing-prepaid-api-billing
