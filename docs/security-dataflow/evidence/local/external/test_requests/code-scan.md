# WolfTrap Python security dataflow inspection

Status: INCONCLUSIVE

Conditional source-to-sink evidence. No vulnerability or exploit confirmed.
Potential severity is impact priority, not verified exploit severity.
Locations use SHA-256 path aliases; source text and original names are omitted.

## WT-CODE-004: Untrusted input reaches an outbound request URL

Potential impact: HIGH; CWE-918.
Source: HTTP_REQUEST; sink: HTTP_URL.

1. SOURCE at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:7
2. TRANSFORM at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:7
3. ASSIGNMENT at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:7
4. SINK at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:9

## WT-CODE-004: Untrusted input reaches an outbound request URL

Potential impact: HIGH; CWE-918.
Source: HTTP_REQUEST; sink: HTTP_URL.

1. SOURCE at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:14
2. TRANSFORM at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:14
3. ASSIGNMENT at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:14
4. SINK at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:17

## WT-CODE-004: Untrusted input reaches an outbound request URL

Potential impact: HIGH; CWE-918.
Source: HTTP_REQUEST; sink: HTTP_URL.

1. SOURCE at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:20
2. TRANSFORM at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:20
3. ASSIGNMENT at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:20
4. SINK at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:22

## Coverage gaps

- UNRESOLVED_IMPORT at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:2
- UNRESOLVED_CALL at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:29
- UNRESOLVED_CALL at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:40
- UNRESOLVED_CALL at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:48
- UNRESOLVED_CALL at source-2ada4feb78477a2cbb0c1399ba1326e066d04a42220f7d6d79bdbe5e9cfc1c94.py:51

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

