# Static authority scan hardening

Updated: 2026-12-01. Status: QUALIFIED_DRAFT_PR_60.

## Authorized objective

The owner authorized fixing the scanner defects found during the preceding
read-only review and making preventive authority checks more effective.
Continuously preserve source, tests, evidence and continuation notes on the
owned review branch. Existing no-merge and production-release holds remain.

This work extends WolfTrap's offline static analysis. It does not install,
execute or repair third-party applications, disclose private review findings,
exercise external targets, spend provider credits, or change WolfAlibi's runtime.
Public regression inputs are newly authored synthetic cases.

## Branch and coordination

- Repository: Bropdrop/WolfTrap.
- Branch: feat/python-authority-scan-hardening-v1.
- Draft pull request: https://github.com/Bropdrop/WolfTrap/pull/60.
- Qualified runtime: 14aa5d56efaf84fd656064df8ec29283f3f3416c,
  tree 13ee5cbe0a9453e1bb7f2b65ed2b647663ee5487.
- Base: authority-gate-assurance draft PR #58, source
  fd0873b8d1fc75021c66cd9a29ae78b180ec56b1.
- Main remains at 7962c3a77b3e94145ec99063c142d860e6389bb2 at task start.
- Ergo provider draft PR #59 is a parallel child of #58; preserve its work.
- The original review engine and target source snapshots remain unchanged.

## Implementation targets

1. Recognize synchronous and asynchronous Python process launch syntax.
2. Follow bounded literal argv construction through selected local modules;
   never import or evaluate target modules. Separate traced launch signals
   from unresolved dangerous command-builder signals.
3. Add narrow optional-sender-guard and wildcard-host/auth-disabled default
   review patterns, with safe counterexamples and precise limitations.
4. Preserve findings and continue independent CI jobs/files after unsupported
   inputs. Keep the overall result inconclusive when coverage is incomplete.
5. Report inputs read, analysis completion and cross-workflow coverage honestly.
6. Resolve bounded literal runner matrices without executing dynamic generators.
7. Preserve evidence privacy, deterministic reports and legacy verification.

## Qualification

Focused regression and negative controls are implemented, including the original
four launch shapes, invalid-input continuation, alias/shadow handling, source
no-execution canaries, legacy evidence verification and rehashed contradictory
evidence rejection. The source-bound runner and isolated-network hosted workflow
passed: 507 full-suite tests, 14 authored control scenarios, legacy-v1
verification, and source/report screening. Both push and PR runs succeeded.
See QUALIFICATION.md for exact source identities, run links and evidence.
Separate AI review found and repaired additional input, resource and evidence
consistency defects; see REVIEW.md. No live-system qualification is implied.

Expected limitations remain explicit: static review signals are not proven
exploits; unsupported syntax and unresolved suspicious flows cannot establish
safety; model output and repository instructions do not grant authority;
source analysis cannot establish actual host isolation or network reachability.

## Resume

Fetch this branch, inspect its actual head and working-tree state, then read
QUALIFICATION.md and REVIEW.md when present. Continue from saved evidence,
preserving concurrent branches. Do not infer merge/release authorization from
a successful test run or a green draft pull request.
