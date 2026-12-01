# WolfTrap Stage 3: local build inspection

> Read-only static triage. A finding is not a confirmed exploit; absence of
> pattern matches is not evidence that a build is secure.

Status: **REVIEW_REQUIRED**
Supported files read: 1
Files with all supported file-local checks completed: 1
Cross-workflow analysis: COMPLETE
Review-required findings: 1
Unknown inputs: 0

## Findings

### WT-GHA-007 — Pull-request execution on an explicitly self-hosted runner

- Location: .github/workflows/b.yml:8
- Severity: HIGH (conditional static)
- Contributing factors: pull_request_trigger, explicit_self_hosted_runner
- Recommendation: Avoid PR-controlled jobs on persistent self-hosted runners; use isolated ephemeral runners and restrictive approval policies.


## Input coverage

A completed evidence manifest means files were written consistently; it does not make partial analysis complete.

- .github/workflows/b.yml: COMPLETE (read: true)
