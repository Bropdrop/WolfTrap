> Historical first attempt. The completed natural-source trial is in [RESULTS-v2.md](RESULTS-v2.md),
> the completed control trial is in [RESULTS-controls-v1.md](RESULTS-controls-v1.md), and current cumulative accounting is in [ACCOUNTING-RESULTS.json](ACCOUNTING-RESULTS.json).

# Repository API smoke result

Status: **INCONCLUSIVE — provider request rejected**.

- Launch commit: `47743f09c08d021d9733caa85c0068f1c055188e`.
- Hosted run: https://github.com/Bropdrop/WolfTrap/actions/runs/46799889623.
- Six full-input counting requests succeeded.
- The first generation request was rejected; zero model reviews completed.
- Five planned generation requests were not sent. No automatic retry occurred.
- The local reservation ledger retained $0.2252625. This is not a reported provider charge; provider billing remains unreconciled.
- Detailed owner diagnostics were encrypted and retained privately.
- Original artifact digest, delivery hashes, authenticated decryption and ledger chain verified.

## Input counts

| Selected source set | Model only | Static plus model |
| --- | ---: | ---: |
| Aider | 72,798 | 82,005 |
| smolagents | 69,050 | 74,105 |
| MCP filesystem | 66,697 | 68,907 |

All inputs fit the 100,000-token cap. Total counted input was 433,562 tokens.
At the fixed conservative input/output rates and maximum outputs, the planned
six-request reservation would have been $1.323905. That figure is a planning calculation; provider billed usage was not returned.

## What the trial established

The hosted environment found the named credential, reproduced the frozen source
and static reports, obtained the permanent launch claim, completed the free
pre-counts, stopped after the provider rejection, and retained encrypted evidence.
The 47 mock transport/claim tests also passed in the hosted preflight.

It did not establish model review quality, successful response normalization,
confirmed target vulnerabilities, or live-action authority-gate effectiveness.
The larger controlled benchmark remains pending.

## Continue

Resolve the provider-side blocker described in the private owner report. Do not
delete/reset the permanent claim or rerun this workflow. A future attempt needs
a new recorded identity and must account for the retained reservation within the
original $2 allocation unless the owner changes it. The exact immutable source
sets, request templates, schema and evidence remain available for that attempt.

The existing scanner runtime remains unchanged; nothing was merged or released.
