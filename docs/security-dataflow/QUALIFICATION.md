# Security dataflow qualification

Updated: 2026-12-02.

Status: local and hosted qualification PASSED for the documented acceptance
gate; overall assessment `LIMITATIONS_OBSERVED` because one scored safe
proposition still produces a conservative false positive.

Preserved in [draft PR #62](https://github.com/Bropdrop/WolfTrap/pull/62).
This is an extension to the qualified static-authority scanner at
`8c4053a46f9d4bda9d91f59381e7ffeea783aa00`. It is not a release, merge or
production deployment. No additional OpenAI API calls were made for this work.

Qualified source commit: `d03129a60e312c79221f0b18691f5842d98fa1f7`.
Qualified tree: `2af7c5c13fb4b741f163c946c7363f6a9446c637`.
The later evidence-preservation commit changes documentation/evidence only.

## Implemented and exercised

The standalone `scan-code` mode adds five bounded Python source-to-sink rules,
ordered JSON/Markdown/SARIF evidence, and source reanalysis in `verify-code`.
The existing `scan-effects` implementation and evidence versions are unchanged.

Focused tests passed in a fresh process:

- 44 engine tests.
- 52 separately authored adversarial tests.
- 34 source-reader, report, CLI, evidence-integrity and source-binding tests.
- Total: 130 focused tests, zero failures or errors.

The full regression suite passed **637 tests**, locally and in
[GitHub Actions run 46813144616](https://github.com/Bropdrop/WolfTrap/actions/runs/46813144616),
attempt 1. Both recorded zero failures, errors, skipped tests, expected failures
or unexpected successes, and a clean, stable exact source revision. The hosted
qualification verified a distinct network namespace with only loopback present;
the local run did not claim namespace isolation.

The independent review caught and repaired list insertion, unary-negative
indexing, reversed slices, in-place list aliasing/growth limits, numeric URL
provenance, unknown receiver coverage and branch-alias propagation. Final
focused join checks also verified that later input, rather than overwritten
earlier input, supplies a finding's source location.

## Frozen controls and observed results

| Evaluation | Authored controls | Required external flows detected | Safe external propositions incorrectly flagged |
| --- | --- | --- | --- |
| First implementation | 14/14 | 15/15 | 2/3 |
| Repaired implementation | 14/14 | 15/15 | 1/3 |

The first local measurement is preserved in
[FIRST-EVALUATION.json](FIRST-EVALUATION.json), including engine and control
hashes. It was a development measurement, not qualification of a committed
release. The repaired measurement uses the same source fixtures and labels.
It is a regression replay after exposure to the failures, not a fresh blinded
evaluation.

Authored specification SHA-256:
`ab22d150451d6db86fe82d31997395867a5575244d609ca6d6b43490b5ba6348`.

External specification SHA-256:
`f0a83c7da0bc1ce7e345336fbd42dfe7fb7a25276b11535b3d7fd59592183d49`.

Four unmodified fixtures come from
[`github/codeql` at `089a29c62d9183de8634b2c243515c63f9f7002b`](https://github.com/github/codeql/tree/089a29c62d9183de8634b2c243515c63f9f7002b/python/ql/test/query-tests/Security).
They are public security test cases, not vulnerabilities newly found in GitHub
services. CodeQL itself was not run. The fifteen scored flows cover eight shell
operations, three dynamic-code operations, one pickle operation and three
Requests URL operations. SQLite is exercised by authored and independent unit
controls rather than these external fixtures.

The three external safe propositions are a genuine YAML SafeLoader, an
explicit two-value allowlist before `eval`, and a restricted character pattern
before a shell operation. The first two are now distinguished correctly.

### Remaining conservative false positive

`command_injection.py:80` receives a candidate although its preceding literal
regex restricts the input sufficiently for that specific command construction.
The scanner does not model that regex as a sanitizer. A universal exemption
would be unsafe: Python `$` allows a final newline, whose effect depends on the
surrounding shell string. The candidate remains counted as a false positive for
the frozen proposition.

The qualification gate requires all fourteen authored cases, all fifteen
required external flows and no additional false positive among the scored safe
propositions. It explicitly permits this one known conservative false positive
and records overall `LIMITATIONS_OBSERVED`; it does not relabel that example as
vulnerable to obtain a perfect score.

An [erratum](EXTERNAL-ERRATA.json) corrects two unscored location annotations
for the Requests fixture. The source bytes, required-flow labels, safe labels,
counts and frozen specification hash remain unchanged.

## Evidence and interpretation

Preserved evidence includes:

- [Full local qualification](evidence/local/qualification.json) and
  [637-test result](evidence/local/unit-tests.json).
- All 132 local output files, including control reports, SARIF, manifests and
  comparisons to the unchanged effect scanner, under `evidence/local/`.
- [Hosted qualification](evidence/hosted-qualification.json),
  [download and comparison verification](evidence/hosted-verification.json),
  and [selected hosted log lines](evidence/hosted-log-excerpts.txt).
- [SHA-256 inventory](evidence/SHA256SUMS) of the preserved evidence.

The hosted artifact is `wolftrap-security-dataflow`, ID `15571623425`, 135,553
bytes. Its GitHub-reported ZIP SHA-256 is
`f459375b6d5305320cb9ae4653fee95982eacb1c98e493b1dce2e04582ec6c30`.
The ZIP was downloaded, its digest checked, all 132 members validated and every
manifest entry checked. Its 131 non-qualification files match local bytes
exactly. The qualification report differs only in the verified network
namespace value. Hosted retention is 14 days; the evidence is also preserved
in this repository.

For every qualification control, the script checks internal report consistency
and reanalyzes the source to require an exact match. A separate unit test shows
that an internally consistent, fully rehashed report with a forged sink line
is rejected by source reanalysis.

The legacy effect scanner produced no effect-rule findings on the fourteen
authored packets; several of its results were already `INCONCLUSIVE`. The new
results demonstrate added detection coverage for five different contracts.
They do not establish that the old scanner certified those packets as safe or
that the new scanner has a measured production recall rate.

These finite controls do not measure representative real-repository accuracy,
prove exploitability, establish external authentication/network behavior, or
qualify unsupported languages and frameworks. All findings remain conditional
review candidates, and every report states zero confirmed vulnerabilities.

No target code, target dependency, live exploit or model provider is invoked by
the scanner. Hosted setup fetches the reviewed Python/YAML tooling and uploads
screened artifacts; the qualification itself is designed to run in an isolated
network namespace. Local namespace isolation must only be claimed when the
recorded qualification environment verifies it.
