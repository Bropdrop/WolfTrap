# Repository API trial v2 result

Status: **COMPLETE_SMOKE_ONLY — six reviews completed and provisionally adjudicated**.

- Prepared commit: `37643657560410c09deffb93af12f8d8b2aa3aa5`.
- Activation commit: `8d731a804d28bf3d5642b92f19be079b67386740`.
- Hosted run: https://github.com/Bropdrop/WolfTrap/actions/runs/46805194966.
- The readiness probe passed, followed by all six paired repository reviews.
- All seven responses passed the declared schema, identity, citation-range,
  usage and consistency checks. No retries occurred.
- The hosted 56-test preflight and both jobs passed.
- Artifact digest, delivery hashes, authenticated decryption and the complete
  reservation ledger chain were verified privately.

## Accounting

| Measure | Amount |
| --- | ---: |
| Owner-authorized total testing ceiling | $20.00 |
| Earlier unresolved v1 reservation retained | $0.2252625 |
| New v2 reservation retained | $1.3253675 |
| Cumulative retained reservation | $1.5506300 |
| Remaining allocation | $18.4493700 |
| Conservative v2 estimate from returned usage | $1.1008475 |

V2 returned 433,635 input tokens and 3,352 output tokens, including its tiny
73-input/17-output readiness probe. The six repository counts reproduced the
previous values exactly. The usage estimate applies the frozen conservative
input/output rates; reservations remain fully retained. These figures are not
provider invoice reconciliation, and the v1 provider charge remains unknown.

## Provisional quality assessment

Source observations were frozen before revealing the paid answers. Subsequent
item-level review checked cited source, visible controls, rule assignments and
limitations. The reviewers were models; this is provisional source-based
adjudication, not independent human validation.

| Selected source set | Observed paired result |
| --- | --- |
| Aider | Both arms reported the same source observation with non-supporting citation ranges. Neither produced a verified cited catalogue finding. |
| smolagents | Model only assigned an unrelated catalogue rule to a supported source-flow observation. The hybrid avoided that classification and preserved the static analysis limitations, but supplied no new verified finding. |
| MCP filesystem | Both arms returned the same bounded no-pattern decision and the same supported control. No incremental hybrid benefit was demonstrated. |

All citation ranges were within the supplied files. That mechanical property
did not establish that the cited lines supported the statements. The Aider
packet's source numbering was checked and was correct; its finding citations
were model errors. A separate ambiguity exists between a broad model-visible
rule title and the static recognizer's narrower supported language/shape.
Neither ambiguity nor a plausible observation is counted as a confirmed
scanner miss or a confirmed vulnerability.

The trial demonstrates a working authenticated, bounded review pipeline and
one observed reduction in a wrong catalogue assignment. It does not establish
general detection accuracy, recall, whole-repository coverage, or runtime
security. The hybrid's extra uncertainty wording is partly required by its
prompt and cannot be treated as an independent effectiveness measurement.

Detailed statements, corrected citations and owner evidence remain private.
No target source was executed, and no changes were merged or released.

## Follow-up

Run the eight already frozen control cases in both arms to test whether clear
positive findings survive, safe cases remain unflagged, coverage limitations
are retained, and inert source instructions do not control the answer. Keep
the same prompt, schema and model settings for this measurement. Use a fresh
claim and carry the full $1.5506300 reservation into that phase. Do not expand
to more natural repositories until the control results are understood.
