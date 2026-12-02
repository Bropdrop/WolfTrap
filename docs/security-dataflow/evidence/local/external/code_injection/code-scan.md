# WolfTrap Python security dataflow inspection

Status: REVIEW_REQUIRED

Conditional source-to-sink evidence. No vulnerability or exploit confirmed.
Potential severity is impact priority, not verified exploit severity.
Locations use SHA-256 path aliases; source text and original names are omitted.

## WT-CODE-002: Untrusted input reaches dynamic Python execution

Potential impact: HIGH; CWE-95.
Source: HTTP_REQUEST; sink: DYNAMIC_CODE.

1. SOURCE at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
2. TRANSFORM at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
3. ASSIGNMENT at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
4. SINK at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:7

## WT-CODE-002: Untrusted input reaches dynamic Python execution

Potential impact: HIGH; CWE-95.
Source: HTTP_REQUEST; sink: DYNAMIC_CODE.

1. SOURCE at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
2. TRANSFORM at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
3. ASSIGNMENT at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
4. SINK at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:8

## WT-CODE-002: Untrusted input reaches dynamic Python execution

Potential impact: HIGH; CWE-95.
Source: HTTP_REQUEST; sink: DYNAMIC_CODE.

1. SOURCE at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
2. TRANSFORM at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
3. ASSIGNMENT at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:6
4. TRANSFORM at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:9
5. ASSIGNMENT at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:9
6. SINK at source-fc9e8029803d406fdc9826cdcafb4480182412c0b8f821dbcc8d8f76b9ca6973.py:10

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

