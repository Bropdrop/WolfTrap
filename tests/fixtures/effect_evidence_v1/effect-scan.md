# WolfTrap 5.2 protected-effect boundary triage

Conditional, offline source-pattern review. No vulnerability or exploit confirmed.

Status: REVIEW_REQUIRED

SHA-256 path aliases hide original source paths; no source or credentials copied.

- WT-EFFECT-001 at source-ef0ecc97a9e678e23ad77ea341fd81fb27bb2e63608a6556074ca2225ae69330.py:2 — Agent launched with an unrestricted execution flag (UNRESTRICTED_CLI_FLAG_IN_COMMAND_SOURCE)

Human review must establish intended scope and real execution controls.
Agent instructions cannot grant themselves protected-effect authority.

