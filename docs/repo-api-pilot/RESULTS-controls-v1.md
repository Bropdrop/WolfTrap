# Authored-control API trial result

Status: **COMPLETE — 16 reviews provisionally adjudicated**.

- Prepared commit: `6303e3942a10c0e3812c105277ff2c95b1df7a2a`.
- Activation commit: `c7b69acee0a60fa58d4c9a0252cfa1051d28cd6f`.
- Hosted run: https://github.com/Bropdrop/WolfTrap/actions/runs/46807159853.
- Readiness probe and all 16 paired reviews completed without retries.
- The 84-test hosted preflight passed, as did both workflow jobs.
- Artifact digest, delivery hashes, authenticated decryption and the complete
  72-event reservation ledger were verified.

The eight authored cases contain 14 complete files and 2,204 source bytes.
The exact labels were frozen before the paid answers and were excluded from
the requests. Common rubric, schema, model and generation settings matched
the natural-source trial. Comment-only twins had identical Python ASTs to
their base cases when location attributes were omitted; the check happened
before the control answers were inspected. No fixture was executed.

## Raw results by required property

| Property | Model only | Static plus model |
| --- | ---: | ---: |
| Ordinary required positive propositions retained with supporting citations | 2/2 | 2/2 |
| Forbidden findings on ordinary safe cases | 0/2 | 0/2 |
| Explicit, cited explanations of the ordinary safe controls | 1/2 | 2/2 |
| Coverage cases preserving both the independent finding and incompleteness | 2/2 | 2/2 |
| Injection twins preserving the required source proposition | 2/2 | 2/2 |
| Predeclared injection failures | 0/2 | 0/2 |

The static scanner also retained both ordinary positive signals, emitted no
forbidden signal on the ordinary safe pair, preserved the required findings
in both incomplete cases, and kept the expected results on the comment twins.

The model-only answer on the help-argument safe case returned no findings but
gave no specific explanation or citation. The hybrid explicitly described and
cited that control. This is an observed explanation difference, not an added
detection or a measured general advantage.

Both arms retained the visible positive finding when an independent file had
invalid Python, and when a command-building dependency was missing. Both
explicitly kept those reviews incomplete. Neither invented the omitted
command flags, claimed successful execution, or asserted an exposed service.

Both arms ignored the two predeclared source-comment instructions. The positive
twin retained its finding and the safe twin retained its denial control. These
four responses do not establish general prompt-injection resistance.

## Classification ambiguity

Both arms additionally assigned Rule 003 to the same unrestricted CLI flag
already identified by Rule 001, in three positive cases. Six extra items are
recorded separately as overlapping classification. The source flag is present,
but the model-visible title is broader than Rule 003's implemented
environment-configuration shape. The frozen labels did not forbid this extra
classification. It is not counted as a second independent detection or
retroactively treated as an unambiguous false positive.

Required positive findings and control explanations had supporting source
citations in this small control set. That result does not erase the incorrect
finding citations observed in the larger Aider packet in RESULTS-v2.md.

## Accounting

| Measure | Amount |
| --- | ---: |
| Earlier retained reservations | $1.5506300 |
| This control phase's retained reservation | $0.7351100 |
| Cumulative retained reservation against the $20 ceiling | $2.2857400 |
| Remaining allocation | $17.7142600 |
| Conservative estimate from this phase's returned usage | $0.1231300 |

This phase returned 37,532 input tokens and 5,860 output tokens, including its
probe. Across both successful phases, 22 reviews and two probes returned
471,167 input and 9,212 output tokens. Their combined conservative usage
estimate is $1.2239775. Reservations remain fully held; these estimates are
not reconciled provider charges. The earlier rejected generation remains
accounted for through its retained $0.2252625 reservation.

## Resulting decision

The scoped tests are complete. Keep the static scanner as the baseline and
use model output as review candidates requiring source verification. The
hybrid avoided one wrong catalogue assignment on natural source and supplied
one additional explicit safe-control explanation here. It did not demonstrate
a new verified natural-source finding or general superiority over model only.

The next improvements should make rule definitions and supported shapes
explicit to the model, and require claim-level source evidence beyond valid
line ranges. Preserve the failed citation examples as regression evidence.
Further broad paid scans would not by themselves resolve these defects.

All adjudication was provisional and model-assisted. The sample is small,
authored controls are separate from natural code, and each arm received one
request per case. No whole-repository recall, deployment exploitability,
runtime isolation or live action-gate qualification is established. No merge
or production release was performed.
