# Static authority scanner review record

Updated: 2026-12-01. Qualification is recorded separately in QUALIFICATION.md.

Three collaborating AI reviewers implemented and cross-reviewed separate parts
of this change. This provides separate code scrutiny, not independent human
certification. All adversarial inputs were newly authored inert source strings.
They were passed to the scanner; the scanner did not execute their operations.

## Concrete defects addressed

- The original Python Rule 001 relied on synchronous, same-file co-occurrence.
  It now uses bounded argv tracing for supported synchronous/asynchronous
  process calls and selected local command builders. Builder-only evidence
  remains distinguishable from a resolved syntactic process flow.
- Unsupported CI runners previously aborted remaining analysis. Supported
  findings now survive unknown jobs, malformed files and independent
  cross-workflow errors; coverage separately records reads and completed checks.
- Malformed list/dictionary permission values could escape as a TypeError.
  They now become sanitized incomplete-input issues while later inputs continue.
- A malformed Python file could stop the initial lexical pass before later
  valid sources were analyzed. Its error is now local to that pass and the
  complete selected snapshot remains available for other checks.
- Abstract string concatenation and provenance growth needed bounds beyond
  the evaluation-step limit. Constructed strings, values, traversal and related
  locations are capped and truncation cannot silently qualify as complete.
- A local value limit could end the entire selected Python pass before later
  supported launches were inspected. Recovery now invalidates incomplete
  bindings and records a local issue while continuing independent modules and
  functions. Nested mutable aliases and supplied module identities are
  invalidated in place; if bounded recovery cannot finish, analysis stops
  explicitly inconclusively. The global work budget remains unchanged.
- Record subscript replacement and process-module alias mutation could retain
  stale dangerous arguments or resolved process identities. Literal record
  overwrites now update the value; namespace mutation invalidates shared aliases
  and becomes explicit unknown coverage. The earlier `os.system` launch form
  is preserved with bounded shell-string analysis and shadowing controls.
- Structured Python issues could contradict a rehashed clean qualification.
  V2 verification now binds issue/error/status consistency, available inventory,
  counters and bounded related locations.
- Legacy-v1 dispatch could accept the new related-location extension without
  validating aliases. Original v1 records remain supported; the unsupported
  extension is rejected.
- The first qualification runner invocation could not import four existing
  test modules because direct script execution omitted the checkout root from
  the module search path. The run failed rather than qualifying incomplete
  discovery; the runner now explicitly supplies the trusted checkout root.
- Screening selected report paths while uploading an entire directory could
  publish an unexpected unreviewed file. The runner now requires the exact
  expected evidence set, and the workflow copies only explicitly screened files
  into a fresh publication directory before upload.

Regression tests also exercise documentation/argument separation, aliases and
shadowing, known false branches, empty loops, selected import cycles, recursion,
unsupported control flow, malformed input, resource exhaustion, exact origin
coordinates, no-execution canaries, privacy and deterministic output.

## Remaining limits

Python analysis interprets a small abstract value domain and selected statements.
It does not implement Python's complete object, import, control-flow or runtime
mutation semantics. Recognized unknowns make the scan inconclusive; unsupported
patterns may still be missed. A finding does not establish real reachability,
actual flag behavior, absent external authentication or a working exploit.

Literal GitHub matrices support a finite documented grammar; generated values
and type-ambiguous include/exclude comparisons remain unresolved. Completion
means the supported checks ran, not that the workflow is secure.

Evidence hashes and consistency checks are unsigned. A consistent bundle does
not establish trusted authorship or prove that a claimed scan was actually run.
The source-bound qualification records are separate from target-scan evidence.
