# WolfTrap Stage 5.2 — conditional protected-effect inspection

## Qualification boundary

`scan-effects` is a **separate, offline, read-only source reviewer** using
lexical checks and bounded Python argument tracing.
It does not start an agent, execute a tool, access live secrets, test a target,
or determine runtime authorization. Every signal is `REVIEW_REQUIRED`, with
`CONDITIONAL_STATIC` confidence. No match means only `NO_PATTERN_MATCH` for the
supported grammar. Unsafe/unknown/incomplete input means `INCONCLUSIVE`.

Stage 5.2 was informed by three **authorized, read-only** source reviews:

| Source checkpoint | Observed, conditional design boundary | Stage 5.2 review area |
| --- | --- | --- |
| `GoogleChrome/modern-web-guidance-src` `5e5cd33a7738f21281e3027732bcbd58cfa82bf1` | Agent `--yolo`, host `.codex` copy, explicit unsafe sandbox bypass; broad Linux host mounts and unresolved network isolation | Launch, host secrets, bypass, filesystem/network |
| `deepseek-ai/chat-demo` `5d5dd754ebc1948e977ddb880a9eb5aa25f37b4c` | Documented browser BYOK design, `localStorage` key and browser-origin auth headers | Browser key persistence and transmission |
| `google-labs-code/stitch-skills` `0337446dadde6f8c94210444e2aa9d546126480f` | Skill asks agent to extract MCP config keys and upload; wildcard tools; variable API origin and CLI secret; limited URL filtering and response-size checks | Agent instructions, upload, SSRF/resource review |

These reviews are **not** exploit verification. For example, Stitch's upload
skill explicitly requires user confirmation, a positive documented step.
An instruction to ask is not an enforceable authority gate by itself. DeepSeek's
browser key is an explicit bring-your-own-key design choice. Chrome's harness
has other sandbox safeguards not modeled by this lexical scanner.

## Conditional pattern catalogue

| Rule | Review condition, not a proved vulnerability |
| --- | --- |
| `WT-EFFECT-001` | Recognized unrestricted flag (`--yolo`, `--dangerously-skip-permissions`, etc.) in bounded JS/TS, Python or shell command construction |
| `WT-EFFECT-002` | Host agent credential directory/file name correlated with a filesystem copy source in JS/TS, Python or shell |
| `WT-EFFECT-003` | Explicit environment-controlled sandbox bypass in JS/TS, Python or shell |
| `WT-EFFECT-004` | `--dev-bind / /`-style whole-root bind with no local network namespace marker; network isolation elsewhere is unknown |
| `WT-EFFECT-005` | API credential key or `KEYS.apiKey` correlated with browser `localStorage` read/write, not just appearing elsewhere in the file |
| `WT-EFFECT-006` | Browser fetch plus API key in a named auth header value (including quoted keys or `Headers.set`) |
| `WT-EFFECT-007` | URL host safety checker, literal private-host filtering, and HTTP fetch without a recognized hostname-linked DNS lookup marker |
| `WT-EFFECT-008` | Response chunk aggregation without a recognized byte ceiling |
| `WT-EFFECT-009` | `SKILL.md` instructs MCP config key extraction and upload; evidence notes recognized user confirmation |
| `WT-EFFECT-010` | `SKILL.md` tool frontmatter declares wildcard scope and Bash |
| `WT-EFFECT-011` | `SKILL.md` imperatively claims to override trusted instructions or suppress approval |
| `WT-EFFECT-012` | Python outbound uploader combines CLI `--api-key`, selectable `--api-url` and auth header without a recognized host allowlist |
| `WT-EFFECT-013` | Shell `curl -L` / `--location` with output to a variable destination and no recognized `--max-filesize` byte bound. A timeout or redirect-protocol rule alone is not a byte cap |
| `WT-EFFECT-014` | Python optional owner/allowlist condition rejects a sender mismatch only when the owner setting is present, then continues to a possible acceptance path; narrowly recognized missing-owner denial guards suppress the signal |
| `WT-EFFECT-015` | Literal wildcard host and exact Boolean authentication-off defaults coexist in the same Python module/class scope; does not establish actual binding, deployment exposure or absent upstream authentication |

Every rule is a conditional static correlation. Naming or syntax variants,
unselected imports, permission handling in another module, DNS resolution
outside the scanned file, and complex control flow can be missed. A rule match
does not prove the action is callable, reachable, unapproved, or exploitable.
Agent instructions cannot grant themselves capability or override owner policy.

## Bounded Python launch analysis

Rule 001 parses selected Python source as an AST and tracks a limited abstract
value model. It recognizes `subprocess.run`, `Popen`, `call`, `check_call`,
`check_output`, shell helpers, `os.system`, `asyncio.create_subprocess_exec` and
`create_subprocess_shell`, including explicit aliases. Supported argument
construction includes literal lists/tuples, append/extend/addition, selected
local functions and imports, and narrowly recognized dataclass argv records.
Only the supplied snapshot participates: it never imports a target module,
executes a target function, searches for an unselected dependency or contacts
a provider. Source `eval`, `exec`, subprocesses and file operations remain data.

The finding context distinguishes three claims:

| Context | Meaning |
| --- | --- |
| `PYTHON_ARGV_TO_PROCESS` | A recognized flag flows through the supported value model to a recognized process call; actual execution and reachability are unproved |
| `PYTHON_COMMAND_BUILDER_UNRESOLVED` | A returned command value or unresolved process-method pattern contains the flag, but the pass has not established a concrete launch flow |
| `PYTHON_CANONICAL_PROCESS_PATTERN` | A snippet uses the canonical `subprocess`/`asyncio` namespace without a selected explicit import; explicit shadowing is excluded |

A builder-only signal requires review; it does not assert that a process call
exists. Unresolved recognized process commands, recursive dependencies, syntax
errors and exhausted budgets are recorded as coverage issues and make the full
scan `INCONCLUSIVE`, even when other useful findings are retained. A malformed
Python file does not prevent analysis of another selected valid file. Findings
include aliased origin locations in JSON and SARIF when a flag came from another
selected source location.

This is not whole-program Python interpretation. Decorators, dynamic imports,
arbitrary constructors, reflection, monkey-patching and general runtime mutation
cannot establish a resolved flow. Function bodies are considered possible entry
points, and branch merging can conservatively retain possibilities. The pass
does not prove that a command is an agent or that a particular flag has a real
effect for the invoked binary. Safe documentation strings and explicitly safe
commands do not establish an unrestricted-argument signal by co-occurrence.

The single-source `inspect_effect_source` helper returns findings only, for
compatibility. Call `scan_effects` or the CLI when coverage status and selected
cross-file analysis matter; an empty helper list is not a completeness claim.

Rule 014 uses finite owner/sender names and a narrow conditional shape. It does
not establish an authentication bypass outside that shape. Rule 015 supports
plain/annotated assignments and bounded `Field(default=...)` aliases. Settings
from unrelated scopes are not combined; a later reassignment invalidates an
earlier matched default. External configuration may override any default.

## Use

```bash
wolftrap scan-effects --root /path/to/authorized-source \
  --output-dir /tmp/wolftrap-effects
wolftrap verify-effects --evidence-dir /tmp/wolftrap-effects

# Or select exact source files to stay inside bounded inspection:
wolftrap scan-effects --root /path/to/authorized-source \
  --file src/agents/runner.ts --file plugins/upload/SKILL.md \
  --output-dir /tmp/wolftrap-effects-selected
```

- Inputs: `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, `.cjs`, `.py`, `.sh`, and
  **only `SKILL.md`** for Markdown. Unsupported files do not silently receive
  security coverage. Source roots and file components cannot be symlinks.
- Limits: maximum 64 files; 256 KiB per file; 2 MiB aggregate; 1,024 directory
  entries; depth 12; at most 256 findings. Exceeding a bound is inconclusive.
- Python launch limits additionally cap the snapshot at 60,000 AST nodes,
  120,000 analysis steps, call depth 8, expression/block depth 48, 512 items per
  abstract collection, 65,536 bytes per constructed string, 128 related origin
  locations per finding and 256 issues. Authority-pattern analysis caps each
  source at 50,000 AST nodes and depth 96. Budget exhaustion is reported.
- Evidence: `effect-scan.json`, `.md`, `.sarif`, and `.manifest.json`, written
  to a fresh directory outside the target. Reports contain only fixed labels,
  line numbers, and SHA-256 root-relative path aliases, never source text or
  credentials. Manifest hashes are **unsigned consistency checks**, not
  provenance authentication.
- Exit statuses: `0` no recognized pattern, `1` conditional review needed,
  `2` incomplete/unsafe/unknown. `verify-effects` checks saved evidence
  consistency without reading the original source.

### Evidence compatibility

New effect scans use `wolftrap.stage5.2.effect-scan/v2` and the matching v2
manifest. The report adds `coverage.python_analysis` counters and fixed-code
issues, and optional related source locations. The verifier still accepts
original v1 evidence using its original 13-rule catalogue and Rule 001 title;
old saved reports do not need to be rewritten. A committed fixture was generated
by the original engine from newly authored synthetic source and is verified by
the new test suite. Neither format authenticates who created the report.

The CI/build schema retains its existing version and adds coverage fields.
`files_inspected` remains a compatibility alias for inputs read. Consumers
should use `files_read`, `files_fully_analyzed`, per-file/job outcomes and the
separate cross-workflow status when assessing analysis completion.

## CI location repair

The Stage 3 build scanner now uses YAML scalar source marks to locate each
`uses:` action step and `jobs` key. Repeated `actions/checkout@v4` and
`actions/setup-node@v4` in multiple jobs yield distinct locations and findings.
The repair does **not** imply comprehensive source attribution for every other
Stage 3 factor, some of which still use first-occurrence text lookup. The
existing Stage 3–5 and Stage 5.1 semantics remain separate.

## Review questions after a finding

1. What is the trusted authority controlling the action, and is it enforced
   outside any agent-generated instructions?
2. Can the agent access host credentials or unscoped filesystem/network
   capabilities while executing this action?
3. Does outbound upload/download bind approved destination, payload identity,
   maximum bytes, and explicit user authorization?
4. Can a denial, revocation, crash, retry, or competing agent cause a protected
   effect anyway? Verified computation **does not** itself mean authorized.

No live target was exploited, and neither the new lexical rules nor unit tests
replace an independently authored hostile holdout corpus or live qualification.

### Local hostile regression, 2026-11-15

A separately stored, **author-created** synthetic corpus challenged exact
Stage 5.2 checkpoint `451230128a615e501457910453dfa6e4a697aee4`.
The original 50 cases exposed 18 pattern misses; an additional 12 cases exposed
eight false positives. This local repair addresses the demonstrated cases;
both frozen corpora later matched **62/62** labels (37 positive signals,
25 benign negatives). This is a finite self-review, **not independent hostile
qualification** and not an empirical real-world exploit-detection rate.
