# WolfTrap Stage 3: local build inspection

> Read-only static triage. A finding is not a confirmed exploit; absence of
> pattern matches is not evidence that a build is secure.

Status: **INCONCLUSIVE**
Supported files read: 2
Files with all supported file-local checks completed: 1
Cross-workflow analysis: PARTIAL
Review-required findings: 2
Unknown inputs: 1

## Findings

### WT-GHA-003 — Mutable action reference

- Location: .github/workflows/a.yml:7
- Severity: MEDIUM (conditional static)
- Contributing factors: mutable_action_ref
- Recommendation: Pin reviewed actions to complete 40-character commit SHAs.

### WT-GHA-007 — Pull-request execution on an explicitly self-hosted runner

- Location: .github/workflows/b.yml:5
- Severity: HIGH (conditional static)
- Contributing factors: pull_request_trigger, explicit_self_hosted_runner
- Recommendation: Avoid PR-controlled jobs on persistent self-hosted runners; use isolated ephemeral runners and restrictive approval policies.


## Unknown or unsupported inputs

- .github/workflows/a.yml:5 (runner): pull-request runner label expression is unresolved

## Input coverage

A completed evidence manifest means files were written consistently; it does not make partial analysis complete.

- .github/workflows/a.yml: PARTIAL (read: true)
- .github/workflows/b.yml: COMPLETE (read: true)
