# Ergo integration continuation

Updated: 2026-12-01.

## Owner instruction

Reuse/fork useful Amazon Ergo assets to strengthen the system, including
HERCULES. Build and continuously preserve reviewable work. The December 1
authority-gate handoff already authorizes new review branches and preservation;
the existing no-merge and production-release holds remain.

## Exact working scope

- Repository: Bropdrop/WolfTrap.
- New branch: `feat/ergo-governed-provider-v1`.
- Review: https://github.com/Bropdrop/WolfTrap/pull/59 (draft, unmerged).
- Base: `research/authority-gate-assurance-v1` at
  `fd0873b8d1fc75021c66cd9a29ae78b180ec56b1` (PR #58).
- Native WolfAlibi reference, unchanged:
  `a951e1dc248111c73f83149759c3960d6ac9521f` (PR #53).
- Pure Ergo request/response codec, local prepare/normalize CLI, hostile wire
  tests, and real local counter demonstration with fabricated model and signed
  upstream fixtures.
- No paid inference, downloaded weights, remote scanner, live deployment or
  production authority. Current HERCULES repository could not be read (404).

## Files to read

1. `INTEGRATION.md` for the verified source facts, scope and adoption path.
2. `src/wolftrap/ergo_provider.py` for the model-only boundary.
3. `src/wolftrap/ergo_cli.py` for offline request preparation/import.
4. `qualification/ergo/cross_repo.py` for native gate composition checks.
5. `QUALIFICATION.md` and `evidence/` for retained results when recorded.
6. `docs/authority-gate-assurance/HANDOFF.md` and `CONTRACT.md` for inherited limits.

## Continue without losing the work

Fetch the review branch and check its current head and working-tree status.
The native current HERCULES source is the next dependency. Do not patch an old
workspace snapshot and claim it is integrated. Preserve this codec's separation
from transport, billing, credentials and effect authority until each additional
boundary is implemented and qualified. Do not grant model text the ability to
construct owner grants, override destinations or invoke commands.

The retained full suite passed 429 tests with no failures, errors or skips.
The new provider/CLI portion contains 21 tests. The native demonstration passed
16/16 checks from clean sources. Read QUALIFICATION.md for exact revisions,
fixed review findings and the distinctions from unrun live/provider/production
work. Hosted provider qualification also passed at the published source commit.
