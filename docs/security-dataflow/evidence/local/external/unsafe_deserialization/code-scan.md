# WolfTrap Python security dataflow inspection

Status: INCONCLUSIVE

Conditional source-to-sink evidence. No vulnerability or exploit confirmed.
Potential severity is impact priority, not verified exploit severity.
Locations use SHA-256 path aliases; source text and original names are omitted.

## WT-CODE-005: Untrusted input reaches unsafe deserialization

Potential impact: HIGH; CWE-502.
Source: HTTP_REQUEST; sink: UNSAFE_DESERIALIZATION.

1. SOURCE at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:14
2. TRANSFORM at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:14
3. ASSIGNMENT at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:14
4. SINK at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:15

## Coverage gaps

- UNRESOLVED_IMPORT at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:4
- UNRESOLVED_YAML_LOADER at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:16
- UNRESOLVED_CALL at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:18
- UNRESOLVED_IMPORT at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:20
- UNRESOLVED_CALL at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:21
- UNRESOLVED_IMPORT at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:23
- UNRESOLVED_CALL at source-fc62b88e23c0e5f49b02f6c0c184b6cbab4989f96aa5581912dd1ae030c1ca21.py:24

## Limits

- Only the selected Python snapshot and the documented source, transform and sink models are analyzed.
- A source-to-sink trace is a possible static flow, not proof that a route is reachable or exploitable.
- Potential severity describes possible impact; every finding remains conditional and requires review.
- Unknown transformations, unsupported semantics and exhausted limits are coverage gaps, not evidence of safety.
- External policy, authentication, network reachability and runtime isolation are not established by this scan.
- No pattern match is not a security certification; unsupported languages and patterns can contain flaws.
- Double collection detects ordinary source changes but does not create an atomic filesystem snapshot.
- Evidence verification checks internal consistency, not producer authenticity, original source or exploitability.
- Path hashes conceal names but can be guessed; source text, credential values and original paths are omitted.

