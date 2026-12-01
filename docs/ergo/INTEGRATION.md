# HERCULES + Ergo: governed reasoning integration

Updated: 2026-12-01. Initial scope: a runnable, offline-qualified provider codec
and a native laboratory demonstration. Live Ergo inference and integration into
the current HERCULES runtime are not yet qualified.

## What is implemented

`wolftrap.ergo_provider` prepares a bounded, nonstreaming Bedrock Chat
Completions request and normalizes a complete response. The trusted host chooses
one of `us.amazon.ergo-1.0` and `global.amazon.ergo-1.0`; the initial endpoint is
the documented `us-west-2` example. The canonical base model is not an invocable
profile. `medium` is the initially admitted reasoning setting and 8,192 tokens
is the default output allowance. These settings follow the
[AWS model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html)
and [coding-tools guide](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0-coding-tools.html).

The codec has no network transport, credentials, shell, tool executor, grant
issuer, or effect API. It does not authorize prompt disclosure or enforce a
billing cap. Provider text always has `current_authorization: false` and
`status: UNTRUSTED_MODEL_TEXT`. A system instruction reinforces that contract;
the structural separation from execution is the actual property under test.

Request roles, endpoint and wire shape are host-controlled. Strict parsing
rejects duplicate keys, nonfinite numbers, invalid Unicode, excess depth/size,
unrequested tools, mixed tool/text responses, incomplete output and inconsistent
reported token totals. Separately returned reasoning is discarded. Missing
provider metadata remains unknown. Provider-reported identity/usage and local
hashes do not authenticate the provider or prove billing.

The model payload can still contain deceptive or incorrect natural-language
claims. This adapter does not claim to detect every prompt injection. Its answer
is text for review; the host must preserve that distinction when displaying,
storing, forwarding or interpreting it.

| Boundary | Current limit |
| --- | --- |
| User prompt | 64 KiB UTF-8 |
| Raw response | 2 MiB in codec and local import command |
| Visible answer | 256 KiB UTF-8 |
| JSON depth / nodes | 32 / 32,768 |
| Output token setting | 8,192–131,072; default 8,192 |
| Response form | One final assistant text choice with `finish_reason: stop` |
| Profile / region | Explicit US or global profile / `us-west-2` |

Python frozen dataclasses prevent accidental mutation; they are not containment
against hostile code running in the same interpreter. A separately trusted
transport must authenticate TLS/origin, validate HTTP status, bound body reads,
reject redirects, manage credentials, and apply disclosure/spending policy.

## How the stack fits

| Component | Role in the intended system | Evidence in this increment |
| --- | --- | --- |
| Ergo | Generate analysis, code suggestions and proposed plans | Request/response codec and hostile wire fixtures; no real model call |
| HERCULES | Own trusted configuration, request admission and action dispatch | Compatible with historical model-only architecture; current repository unavailable |
| Ground Truth | Evaluate and bind approved work/evidence at its own authority boundary | Architectural continuation only; no current runtime integration claim |
| WolfAlibi | Require separate, current authority at the actual effect boundary | Actual pinned local counter gate exercised with synthetic signed authorities |
| WolfTrap | Qualify boundaries and inspect retained authority evidence | New adapter tests plus native trace import/review |
| Wolftrax | Present correlated investigations and observed effects | Future consumer; no connected sensor or live UI claim |

The available historical HERCULES `mobile-inference` Rust module is a model-only,
transport-independent contract. It owns provider request construction, rejects
tool/function calls, and does not commit incomplete streams. Its distinct native
GT laboratory keeps authorization current at actual initiation and preserves
operation identity across ambiguous outcomes. The new codec preserves that
separation; it does not patch a stale HERCULES snapshot or introduce a substitute
authority mechanism.

Current `GovernableIntelligence/HERCULES` and `Bropdrop/HERCULES` repository reads
returned 404 on 2026-12-01. The local historical source was used only for design
compatibility; no verified current HERCULES revision is asserted. The public
WolfTrap base is `fd0873b8d1fc75021c66cd9a29ae78b180ec56b1` and the native
WolfAlibi source is `a951e1dc248111c73f83149759c3960d6ac9521f`.

## Reproduce the useful boundary now

From this checkout:

```sh
PYTHONPATH=src python -m unittest discover -s tests -p 'test_ergo*.py' -v

PYTHONPATH=src python -m wolftrap.ergo_cli prepare \
  --prompt-file examples/ergo/prompt.txt \
  --output /tmp/ergo-prepared.json
```

The second command creates a new local file. It does not send its prompt or
read an API key. The file contains the prompt and should be treated accordingly.
Existing files and symlinks are not overwritten. An installed package also
provides the `wolftrap-ergo` command.

Normalize an externally obtained response against the same prompt/configuration:

```sh
PYTHONPATH=src python -m wolftrap.ergo_cli normalize \
  --prompt-file examples/ergo/prompt.txt \
  --response-file /path/to/response.json \
  --output /tmp/ergo-normalized.json
```

This is an unverified file import. Successful parsing cannot prove that the
response belongs to the reconstructed request, was sent by Amazon, or resulted
from a new request. A live host must bind response/request identity separately.

For the native gate demonstration, use a reviewed WolfAlibi checkout at the
pin above and its existing `cryptography==50.0.0` dependency:

```sh
python qualification/ergo/cross_repo.py \
  --wolfalibi-source /absolute/path/to/WolfAlibi \
  --output-dir /absolute/path/to/new-ergo-results
```

This runs the actual SQLite counter gate. Fabricated model text claiming owner
approval cannot change the counter. Missing and forged authority are denied.
A separately constructed signed fixture grant permits one increment. An exact
retry after expiration/revocation returns the same historical receipt; a new
revoked operation is denied. Direct read-only SQL checks the real state, and
event signatures are verified under a key retained before the operations.
WolfTrap then reviews the exported native trace.

The test controller does not interpret the model text to produce a grant or
dispatch an operation. It intentionally performs the negative and positive gate
controls separately. This demonstrates compositional boundaries, not a complete
autonomous agent loop. Native upstream assertions are test fixtures, not genuine
TPM or human approval evidence; SQL and signatures share one lab administrator.

## What to reuse and when

[Amazon's release](https://www.aboutamazon.com/amazon-ergo) and its
[Hugging Face model card](https://huggingface.co/Amazon-FMR/Ergo) identify a
1.1-trillion-parameter model with 55 billion active per token. The published
MXFP4 package is 626 GB, MXFP8 is 1.17 TB, and BF16 is 2.22 TB. The active
parameter count does not reduce the stored model to 55 billion parameters.

Use the supported API interface for the first live qualification. Reuse the
upstream serving implementation when self-hosting becomes economical. The
[SGLang launch announcement](https://www.lmsys.org/blog/2026-12-01-amazon-ergo)
documents day-one serving support and a four-GB300 MXFP4 recipe. Its 6.48 GB
DSpark artifact is a speculative draft model paired with Ergo, not a demonstrated
standalone replacement. No weight files or serving containers were downloaded.
No upstream fork is needed for this codec; fork a runtime when a concrete source
change is required. The self-hosted endpoint adapter remains unimplemented.

The [Amazon Ergo Open-Weights License](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0-license.html)
permits modification, fine-tuning, redistribution and commercial incorporation
subject to its terms. It is a custom license, not Apache/MIT. Redistributed
model material must retain that license and follow its acceptable-use policy.
Its separate-agreement trigger concerns a defined Model-as-a-Service business
above US$20 million aggregate gross revenue over a consecutive 12-month period;
the text expressly distinguishes internal/research and ordinary own-product
component use. Do not relicense Amazon weights as WolfTrap Apache-2.0. This
increment contains original integration code and source references, not copied
model weights or upstream implementation code.

AWS's published standard prices per million tokens are US$1 input / US$3 output
for the global profile and US$1.10 / US$3.30 for US cross-region inference.
These are launch-date rates, not a spending authorization or estimated bill.
The 2,200-token/second announcement concerns Turbo limited preview; this adapter
has no measured throughput. Check current account access, routing and pricing
before a funded trial. Neither configured profile establishes Canadian-only
processing, and a Canadian client location does not change that.

## Next bounded integration

1. Obtain the current HERCULES checkout and reconcile its provider registry,
   credential resolver and model-only parser at an exact revision.
2. Add the same bounded Ergo profile to its trusted native transport. Preserve
   existing Plan mode, tool refusal and current action-authorization boundaries.
3. Qualify HTTP errors, redirects, timeout/cancel, partial bodies, provider field
   differences and authenticated request correlation using a local fake server.
4. Add durable pre-request spending reservation and reconciliation, explicit
   data-disclosure policy, no unapproved fallback, and bounded retry behavior.
   Provider usage alone is not a hard spend cap; uncertain calls remain reserved.
5. Run a separately authorized small live Ergo benchmark on synthetic WolfTrap
   cases, measuring completion quality, latency, usage and hostile-input behavior.
6. Only then consider agent proposals through the existing native action gate,
   genuine human approval, protected read/send adapters and authenticated sensors.

Larger capability work can follow: compare independently generated repair
candidates, replay WolfTrap adversarial cases, and retain verified evidence for
HERCULES review. Fine-tuning requires a separately reviewed dataset and compute
budget. A faster model does not by itself establish action safety or universal
intrusion detection.
