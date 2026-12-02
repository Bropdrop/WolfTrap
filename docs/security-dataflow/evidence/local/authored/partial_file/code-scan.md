# WolfTrap Python security dataflow inspection

Status: INCONCLUSIVE

Conditional source-to-sink evidence. No vulnerability or exploit confirmed.
Potential severity is impact priority, not verified exploit severity.
Locations use SHA-256 path aliases; source text and original names are omitted.

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: CONSOLE_INPUT; sink: SHELL_COMMAND.

1. SOURCE at source-4a5b41e3baadee0baf005de03d6147999639b53fe6da1820bf453dbebf686c95.py:2
2. ASSIGNMENT at source-4a5b41e3baadee0baf005de03d6147999639b53fe6da1820bf453dbebf686c95.py:2
3. SINK at source-4a5b41e3baadee0baf005de03d6147999639b53fe6da1820bf453dbebf686c95.py:3

## Coverage gaps

- SYNTAX_ERROR at source-f0de093a8c24f6a3ed1c71a2eedb8d29cb68daa281b1dd2323b67d75ce3fb800.py:1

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

