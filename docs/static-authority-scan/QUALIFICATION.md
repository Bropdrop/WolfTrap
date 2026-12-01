# Static authority scanner qualification

Updated: 2026-12-01. Status: PENDING_FIXED_COMMIT_RUN.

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

## Measured results

Implementation tests and control smoke runs have passed during development.
Exact published source identity, final full-suite count, hosted run URL and
preserved evidence hashes will be recorded after the fixed-commit run.

No merge, release, deployment or runtime enforcement is authorized by this file.
