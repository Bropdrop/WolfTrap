# Python security dataflow inspection

`scan-code` is an additional, source-only WolfTrap inspector for serious Python
injection and deserialization candidates. It follows supported external input
through values and local function calls to a security-sensitive operation. It
does not execute inspected code, import its modules, install its dependencies,
contact a target, or use a model API.

This draft adds coverage alongside `scan-effects`; it does not replace that
scanner's agent authority, credential, sandbox, and skill checks. The existing
effect evidence schemas and previously recorded API experiments are unchanged.

## Run and verify

From a reviewed checkout containing this change:

```bash
PYTHONPATH=src python -m wolftrap scan-code \
  --root /path/to/authorized/source \
  --file app.py --file helpers.py \
  --output-dir /tmp/wolftrap-code-review

PYTHONPATH=src python -m wolftrap verify-code \
  --evidence-dir /tmp/wolftrap-code-review
```

Use a fresh output directory outside the inspected source. Omit `--file` for
bounded Python discovery. Explicit selection is useful for focused reviews and
retains independent readable files if another selected file cannot be read.

The scanner writes JSON, Markdown, SARIF with ordered `codeFlows`, and an
integrity manifest. Locations contain a SHA-256 alias of the root-relative file
name and the actual source line; source text, original paths and credential
values are omitted. Hash aliases can be guessed and are not encryption.

An ordinary `verify-code` checks the saved report's closed schema, hashes,
bounded locations, rule identities and rendering. A source reanalysis can also
be requested with the same selection:

```bash
PYTHONPATH=src python -m wolftrap verify-code \
  --evidence-dir /tmp/wolftrap-code-review \
  --root /path/to/authorized/source \
  --file app.py --file helpers.py
```

Source reanalysis requires readable inputs and an exact match to a fresh scan,
including source hashes, findings, traces and coverage. Explicit scans require
the explicit file selection again; discovery scans require discovery again.
Reports with input-read errors cannot receive source-bound verification.
Unsupported syntax or other analyzer issues remain visible even when a readable
snapshot can be reanalyzed. Neither verification mode establishes runtime
exploitability or authenticates the report's producer.

## Five rule contracts

All rules carry `HIGH` **potential** impact and
`CONDITIONAL_SOURCE_FLOW` confidence. These are prioritization labels, not
confirmed vulnerabilities or CVSS scores.

| Rule | Required flow | Distinction the analyzer preserves |
| --- | --- | --- |
| `WT-CODE-001`, CWE-78 | Supported external input reaches shell command text in `os.system`, `os.popen`, supported subprocess shell calls, or a recognized explicit POSIX shell `-c` command. | A constant executable with separate argument values and `shell=False` does not establish shell-text injection. Attacker-chosen executables and unsupported interpreter forms remain separate coverage concerns. |
| `WT-CODE-002`, CWE-95 | Supported external input reaches the code argument of resolved builtin `eval` or `exec`, including a supported `compile` transformation. | A locally shadowed function named `eval` is not assumed to be the builtin. A constant expression is not a source-flow finding. |
| `WT-CODE-003`, CWE-89 | Supported external input reaches query text passed to a resolved `sqlite3` connection or cursor's `execute`, `executemany` or `executescript`. | Input passed only as separately bound parameter values does not taint constant SQL text. Passing bound values does not repair query text that was already interpolated. Other database drivers are outside this first model. |
| `WT-CODE-004`, CWE-918 | Supported external input reaches the URL argument of a modeled Requests call/session or `urllib.request.urlopen`, optionally through `Request`. | Input supplied only in query parameters to a fixed URL is not this rule. A candidate does not prove private-network access, an exploitable redirect or a missing external egress policy. |
| `WT-CODE-005`, CWE-502 | Supported external input reaches `pickle.load`/`loads`, explicit unsafe YAML loading, or YAML loading with a resolved unsafe loader. | Genuine `SafeLoader`, `CSafeLoader` and `safe_load` are not object-construction findings. Parsed data still retains its provenance if later passed into another dangerous operation. An unresolved/default loader is an analysis gap. |

These contracts are intentionally narrower than generic function-name matches.
A literal `eval` inside documentation, an ordinary `execute` method, or a
variable merely named `user_input` does not establish the required flow.

## Supported source and propagation model

The initial sources are resolved builtin `input()`, `sys.argv`, and supported
Flask request fields/methods: `args`, `form`, `values`, `data`, `json`, `stream`,
`get_json()` and `get_data()`. Arbitrary function parameters are not invented
sources. A function can receive source data through a resolved local call.

The abstract analysis tracks selected assignments, aliases, bounded containers,
string construction, f-strings, transforms, local function arguments/returns,
and local imports within the selected source snapshot. It recognizes selected
constant/dead branches and finite literal guards. It scans supported function
bodies as possible entry points, so a trace does not establish that a web route
or application call can actually reach that function. Unbound parameters at
security-sensitive operations are reported as coverage issues.

Imports are resolved as source names and documented external API models. Target
modules are never imported. Method dispatch, arbitrary decorators, dynamically
loaded modules, generated code, unknown dependencies and full object state are
not generally modeled. Unsupported transformations preserve available taint
and mark the analysis incomplete rather than silently certifying safety.

## Bounds and outcomes

Input is limited to 64 files, 256 KiB per file, and 2 MiB total. Analysis limits
include 60,000 AST nodes, 120,000 evaluation steps, call depth 8, expression
depth 48, 128 container items, 16 flows per value, 64 locations per trace, 256
findings and 256 analysis issues. The report records the actual limits and
counters. Exhausting a limit is an explicit coverage gap; preserved findings
can still be useful.

| Result | Meaning |
| --- | --- |
| `REVIEW_REQUIRED`, exit 1 | At least one supported source-flow candidate was found without a recorded input/analysis gap. |
| `NO_PATTERN_MATCH`, exit 0 | No supported candidate was found in the inspected snapshot. This is not a security certification. |
| `INCONCLUSIVE`, exit 2 | Input errors, unresolved flows, unsupported semantics or limits prevent a complete result. Independent findings may still be present. |

JavaScript/TypeScript, Java, Go, C/C++, general authorization logic, path
traversal, package CVEs, races and runtime isolation are not covered by this new
Python mode. Existing WolfTrap modes retain their own bounded capabilities.

## Qualification and external controls

[AUTHORED-CONTROLS.json](AUTHORED-CONTROLS.json) freezes fourteen source-only
control cases, including safe twins, cross-file flow, partial syntax, an
unknown transform and an instruction-like comment.
[EXTERNAL-CONTROLS.json](EXTERNAL-CONTROLS.json) fixes fifteen dangerous-flow
propositions and three safe propositions in four unmodified public CodeQL
fixtures at a pinned commit. The upstream MIT license is preserved beside the
fixtures. These are tests authored by a separate project, not discoveries of
flaws in that project's production systems. CodeQL itself is not run and its
full rule scope is not used as a parity target.

The first evaluation and any later repairs are recorded separately. Expected
labels and source fixtures are not changed to hide a miss or false positive.
An [annotation erratum](EXTERNAL-ERRATA.json) corrects two unscored call-line
references in the frozen external specification without changing its labels.
See [QUALIFICATION.md](QUALIFICATION.md) for actual results and remaining gaps.

## Primary references

- [Python subprocess security considerations](https://docs.python.org/3.12/library/subprocess.html#security-considerations).
- [Python SQLite parameter binding](https://docs.python.org/3.12/library/sqlite3.html#how-to-use-placeholders-to-bind-values-in-sql-queries).
- [Python pickle security warning](https://docs.python.org/3.12/library/pickle.html).
- [Flask request API](https://flask.palletsprojects.com/en/stable/api/#incoming-request-data).
- [PyYAML loader documentation](https://pyyaml.org/wiki/PyYAMLDocumentation).
- [OWASP SSRF prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
