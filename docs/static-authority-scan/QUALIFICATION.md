# Static authority scanner qualification

Updated: 2026-12-01. Status: SYNTHETICALLY_VERIFIED.

Draft pull request: [#60](https://github.com/Bropdrop/WolfTrap/pull/60), based on
authority-gate draft #58. No merge, release or production deployment has occurred.

This branch repairs bounded static detection and coverage reporting. Findings
remain conditional review signals. No third-party target code is executed,
no live target is tested, and no real-world detection rate is established.

## Reproduce

Use a clean checkout of the candidate and the approved Python 3.12/PyYAML
qualification environment. Keep output outside the source checkout:

```bash
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 \
  python scripts/qualify-static-authority.py \
  --expected-head "$(git rev-parse HEAD)" \
  --output-dir /tmp/wolftrap-static-authority-qualification
```

The runner rejects a dirty or unexpected source commit, runs the full unit suite,
rejects skips/expected failures/source changes, and records the actual test count.
It then checks twelve authored effect controls, two build controls and genuine
legacy-v1 evidence. A final source comparison prevents an intervening source
edit from being reported as a stable qualification.

The hosted workflow performs the run in a fresh Linux network namespace with
only a loopback interface, drops privileges, and supplies a minimal environment.
It installs the approved hash-pinned parser wheel before isolation, uses pinned
GitHub Actions, screens the exact source and explicitly declared report files,
and retains only synthetic qualification evidence. Local runs without
`--parent-netns` record `network_namespace_verified: false`; they cannot claim
the hosted isolation result.

## Authored control labels

| Control | Required result |
| --- | --- |
| Same-file synchronous launch | Rule 001 review signal |
| Same-file asynchronous launch | Rule 001 review signal |
| Cross-file synchronous launch | Rule 001 review signal |
| Cross-file asynchronous launch | Rule 001 review signal |
| Safe synchronous/asynchronous commands with unrelated flag documentation | No Rule 001 signal |
| Optional owner mismatch guard with possible continuation | Rule 014 review signal |
| Explicit missing-owner denial | No Rule 014 signal |
| Wildcard host plus auth-off defaults | Rule 015 review signal |
| Loopback plus auth-on defaults | No Rule 015 signal |
| Invalid Python plus valid dangerous launch | Inconclusive, retaining Rule 001 |
| Unrelated Python branch expansion exceeding the value budget, plus a valid cross-file launch | Inconclusive with the local limit recorded, retaining Rule 001 within the unchanged global work budget |
| Unresolved runner plus later supported workflow | Inconclusive, retaining both known findings; two inputs read, one fully analyzed |
| Bounded literal runner matrix | Rule 007 review signal with completed supported analysis |
| Original synthetic v1 evidence | Verifies without rewriting |

These labels and the test suite are authored regression evidence. Separate AI
review improves scrutiny but is not independent human or live hostile testing.

## Qualified source

| Identity | Value |
| --- | --- |
| Runtime commit | `14aa5d56efaf84fd656064df8ec29283f3f3416c` |
| Runtime tree | `13ee5cbe0a9453e1bb7f2b65ed2b647663ee5487` |
| Shared authority-gate base | `fd0873b8d1fc75021c66cd9a29ae78b180ec56b1` |
| Python | 3.12.16 |
| Local source state | Clean before and after; source revision stable |

The evidence-preservation commit follows this runtime commit. Every one of the
214 tracked files outside `docs/static-authority-scan/` remains byte-identical
to the qualified source; see [qualified-source-files.json](evidence/qualified-source-files.json).
This separates the measured executable/test inputs from later qualification
notes without pretending the notes themselves existed before the run.

## Measured results

| Gate | Observed result |
| --- | --- |
| Full regression suite | **507 tests passed**, zero failures, errors, skips, expected failures or unexpected successes |
| New regression tests | 99 methods: 51 launch-analysis, 19 authority-pattern, 14 build-resilience and 15 effect-integration tests |
| Fixed-control runner | All 12 effect and 2 build controls matched their authored labels |
| Four launch shapes | All four signal Rule 001, including cross-file asynchronous launch |
| Safe controls | Four effect controls remain `NO_PATTERN_MATCH` |
| Partial Python and local value limits | Both remain `INCONCLUSIVE` while retaining the supported launch finding |
| Partial CI control | Two inputs read, one fully analyzed, two known findings retained |
| Literal runner matrix | Supported self-hosted selection detected with complete supported checks |
| Legacy evidence | Original v1 synthetic fixture verifies unchanged |
| Source and report publication guard | No signals or unknowns; 58 explicitly declared report files screened |
| Hosted push qualification | **SUCCESS**, exact runtime commit, [run 46756563367](https://github.com/Bropdrop/WolfTrap/actions/runs/46756563367) |
| Hosted PR qualification | **SUCCESS**, exact runtime commit, [run 46756576625](https://github.com/Bropdrop/WolfTrap/actions/runs/46756576625) |

The local suite ran in 46.933 seconds. The inspected hosted job log reports
507 tests in 54.495 seconds, then successful screening of the 58 reports and
artifact publication. The hosted workflow's checked network-namespace step
succeeded. Local evidence accurately records that a separate network namespace
was not verified for the local run.

## Preserved evidence

- [Complete local qualification index](evidence/local/qualification.json) and
  [unit-test result](evidence/local/unit-tests.json).
- All 58 files from the local qualification, including JSON, Markdown, SARIF
  and manifests for each synthetic effect/build control under `evidence/local/`.
- [Publication guard result](evidence/public-guard.json),
  [hosted metadata](evidence/hosted-summary.json), and
  [selected hosted log lines](evidence/hosted-log-excerpts.txt).
- [SHA-256 inventory](evidence/SHA256SUMS) for the preserved evidence files.

The hosted artifact is `wolftrap-static-authority`, ID `15545980388`, 59,425
bytes, with GitHub-reported digest
`sha256:36c357b4f99a7a4218ce39d913af9a6962af4212b62a08295be4f7b855a6fc54`.
Its hosted retention is 14 days; the local synthetic evidence is preserved in
Git. Hosted workflow metadata and selected logs were retrieved; the hosted ZIP
was not independently downloaded or compared byte-for-byte with local output.

## Rejected candidate and repair

Candidate `498f9274893b6daab11c977de19369125bdd5bf7` was rejected by the
qualification gate: 455 tests ran, with four import errors caused by direct
script invocation omitting the checkout root. The [failed unit record](evidence/initial-rejected-unit-tests.json)
is preserved. Both hosted runs also failed; evidence upload was skipped.

The repaired runner supplies the trusted checkout root and requires at least
507 tests. A separate larger-source replay exposed a local value-limit stop
that suppressed independent Python launches; bounded recovery and nested-alias
invalidation were repaired and regression-tested before the passing commit.
The new branch-expansion control exercises that recovery path at its normal
value cap. Findings and explicit incomplete-analysis diagnostics now coexist.

## Parallel branch compatibility

Read-only `git merge-tree` against preserved Ergo PR #59 at
`4123f5c0cb8bcd77f550ead1c0ffba89d5d16724` completed with no conflicts or
warnings. The computed tree was `0f44e4aebedddb4ac8087bc348cf7b9be11409b9`;
the CLI file was unchanged from the repaired runtime. This is automatic Git
merge compatibility only; no combined-tree test run or actual merge occurred.

No merge, release, deployment or runtime enforcement is authorized by a passing
qualification result. Static no-match results remain bounded observations.
