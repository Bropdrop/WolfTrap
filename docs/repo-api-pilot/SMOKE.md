> Historical v1 design. Its stopped result is preserved in [RESULTS.md](RESULTS.md).
> The fresh v2 run and revised owner-authorized ceiling are documented in [RETRY-v2.md](RETRY-v2.md).

# First live repository smoke trial

Status: LIVE_ATTEMPT_STOPPED — the provider rejected the first generation.
See [RESULTS.md](RESULTS.md) for verified counts and continuation limits.
The following sections preserve the prepared experiment and its launch design.

Validation: 29 transport tests and 18 claim tests pass with mocked networking;
three full source sets regenerate the frozen static reports and six request
payloads. The excerpt verifier also reconstructs all 12 larger-pilot packets.
See VALIDATION.json and SMOKE-INPUTS.json for hashes and boundaries.
The user has confirmed that OPENAI_API_KEY was saved in GitHub; the actual
credential and model entitlement will be checked only by the bounded workflow.

## Immediate experiment

The user has OpenAI API credits and a key and has asked to test WolfTrap against
repositories. Configure that key as the `OPENAI_API_KEY` repository Actions
secret in Bropdrop/WolfTrap. Never commit or print the key. Saving the secret
does not launch this workflow.

Start with **six inference requests**: one model-only and one static-plus-model
review for each of the three full-file source sets in PREPARATION.json. Both
API arms receive the same selected full files, with original line numbers.
The hybrid arm additionally receives the scanner's report of that exact source
snapshot. This resolves the excerpt/full-file mismatch for this smoke trial.

This is a first integration and usefulness check. It is separate from the
larger controlled experiment in PLAN.md and REVIEW_PROTOCOL.md. Its three
selected source sets do not establish whole-project accuracy or vulnerability
recall. Human/source adjudication of returned claims is still required.

The fixed source sets contain 18 files and 619,331 original source bytes:

| Project | Files | Current offline result |
| --- | ---: | --- |
| Aider | 5 Python files | INCONCLUSIVE; 73 unresolved-analysis entries, zero conditional findings |
| smolagents | 4 Python files | INCONCLUSIVE; 35 unresolved-analysis entries, zero conditional findings |
| MCP filesystem server | 9 TypeScript files | NO_PATTERN_MATCH; zero conditional findings |

All three saved scanner evidence bundles verified. These counts are not
security verdicts. The model is asked to identify supported boundary concerns,
recognize visible controls, and state unresolved context. It has no tools and
cannot change source or invoke an application's actions.

## Budget and transport

- Model: `gpt-6.1-terra`; standard processing only, fixed settings in the runner.
- At most six inference attempts, no retries, no stronger-model fallback.
- At most 100,000 full input tokens and 8,000 output tokens per request.
- Count all six complete inputs before any generation. OpenAI documents the
  Responses input-token counting endpoint as free and outside normal inference
  quota. Any count failure or oversized input stops the run with zero inference
  requests.
- Reserve input at $2.50 and output at $5 per million tokens. This conservative
  input rate covers the documented standard short-context 12-hour cache-write
  rate. Six requests at both token maxima reserve **$1.74**, within a **$2.00
  pilot allocation**. Ordinary uncached rates would give $0.84 at those maxima.
- Reserve durably before each generation request. Retain reservations after
  uncertain delivery; stop on missing/inconsistent usage, model/tier mismatch,
  malformed output, unsupported output items, or invalid citations.
- Current tariff, known feature settings, and the token-count contract form the
  cost basis. This does not cap unrelated account spending or claim control of
  the provider's billing system. Check the provider's usage records afterward.

The endpoint, model, request count, token limits and prices are fixed by code.
No caller-supplied endpoint, target-supplied instructions, or model-generated
proposal can expand them. Account entitlement and remaining credit are not
established by possession of a key; an authentication, access, or quota error
stops the run without a fallback purchase or retry.

## Single-use launch

The preparation branch contains the workflow but **no LAUNCH.json**. Its sole
trigger is a push affecting `docs/repo-api-pilot/LAUNCH.json` on
`research/repo-api-pilot-v1`. It has no pull-request, schedule, or automatic
secret-creation trigger.

After preparation is reviewed and the user confirms the secret is saved,
create one commit on the prepared head adding only LAUNCH.json with seven
fields: expected_parent_sha, run_id, model, max_generation_requests,
budget_usd, preparation_sha256, and schema_sha256. The fixed run identifier is
`wolftrap-repo-api-smoke-2026-12-01-v1`; budget_usd is the exact string `2.00`.
That immutable launch document records the whole-run reservation before
provider access.

A separate job validates the exact push, single parent, newly added launch
file, frozen hashes, first run attempt, and credential presence. It then uses
GitHub's create-reference endpoint once to create:

`refs/heads/research/api-smoke-claim-2026-12-01-v1`

at the launch commit. Only a validated HTTP 201 response grants the claim.
An existing reference, ambiguous response or any other failure stops. The
workflow never deletes, updates or resets that reference. The paid job has
read-only repository permissions, receives the validated claim identity, and
independently rejects rerun attempts. A fresh process or rerun cannot silently
reset the authorized allowance.

The claim job needs repository contents-write permission only for this one
new reference. It is a separate job from the read-only review job; GitHub
permissions are job-scoped. No merge or production release is involved.

If a run stops, inspect its evidence. Do not delete the claim or relaunch to
obtain a favorable result. A subsequent experiment needs a new recorded run
identity and an explicit accounting decision about the remaining allocation.

## Evidence privacy and recovery

Detailed model answers, source packets and local ledger events stay out of
public console output. The workflow publishes a safe aggregate summary and an
encrypted evidence archive. OpenSSL CMS with AES-256-GCM encrypts to the public
certificate `evidence-recipient.crt`; its private recovery key is held outside
Git. Encryption/decryption and rejection of a tampered envelope were checked
locally before preparation.

Owner recovery: decrypt `private-results.tar.gz.cms` to a temporary archive
using the private recovery key and recipient certificate, then inspect the
archive safely. Do not upload decrypted findings to the public repository.
Preserve a private, reviewed result report for the owner after the trial.

## References

- Free complete-input counting: https://help.openai.com/en/articles/4936856-understanding-and-counting-tokens
- Model/pricing: https://developers.openai.com/api/docs/models/gpt-6.1-terra
- Input-count request contract: https://developers.openai.com/api/reference/resources/responses/subresources/input_tokens/methods/count
- GitHub create-reference API: https://docs.github.com/en/rest/git/refs#create-a-reference
- OpenSSL CMS authenticated encryption: https://docs.openssl.org/3.0/man3/CMS_encrypt/
