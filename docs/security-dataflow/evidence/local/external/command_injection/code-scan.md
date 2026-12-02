# WolfTrap Python security dataflow inspection

Status: INCONCLUSIVE

Conditional source-to-sink evidence. No vulnerability or exploit confirmed.
Potential severity is impact priority, not verified exploit severity.
Locations use SHA-256 path aliases; source text and original names are omitted.

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:11
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:11
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:11
4. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:13
5. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:13

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:18
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:18
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:18
4. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:20
5. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:20

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:31
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:31
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:31
4. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:33
5. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:33

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:38
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:38
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:38
4. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:41

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:38
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:38
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:38
4. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:42

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:54
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:54
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:54
4. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:55

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:54
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:54
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:54
4. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:56

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:71
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:71
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:71
4. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:73
5. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:73

## WT-CODE-001: Untrusted input reaches shell command text

Potential impact: HIGH; CWE-78.
Source: HTTP_REQUEST; sink: SHELL_COMMAND.

1. SOURCE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:78
2. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:78
3. ASSIGNMENT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:78
4. TRANSFORM at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:80
5. SINK at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:80

## Coverage gaps

- UNRESOLVED_IMPORT at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:1
- UNSUPPORTED_PROCESS_ARGUMENT_SHAPE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:26
- UNSUPPORTED_PROCESS_ARGUMENT_SHAPE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:57
- UNSUPPORTED_PROCESS_ARGUMENT_SHAPE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:58
- UNSUPPORTED_PROCESS_ARGUMENT_SHAPE at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:59
- UNRESOLVED_CALL at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:72
- UNRESOLVED_CALL at source-7b45d1f7c4cc3edadbdb4e790d904ca3543a35a2dd7ed517209f6bec71e66ede.py:79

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

