# WT-CRYPTO-009 — WOLFCRYPT SENTINEL

Status: SOURCE-REFERENCED / DESIGN ONLY. Independent cryptographic validation, scanner qualification, authority integration and live exposure assessment: NOT_RUN. Production: BLOCKED.

Recorded 2026-12-03. This is an additive research preservation record, not an executable dependency or a release. It does not modify the archived CRYPTOFALL WT-001–008 lineage (research/cryptofall-v1 at ff8059c1d24018c36e03688539184b65537b7334; draft PR #39). The separate WT-009 branch starts from main at 7962c3a77b3e94145ec99063c142d860e6389bb2. The historical dependency review and missing WT-003 packet remain unresolved.

## Public source custody references

- MiniMax-AI/Research, release dated 2026-11-20. Observed upstream commit ff4ea77963fd1670da4c0a0dc5ca1ddc54c086f3, tree 2c9bc031dd8693cd5c9360c5a3fdfca730ebb4c6.
- [Pinned upstream README](https://github.com/MiniMax-AI/Research/blob/ff4ea77963fd1670da4c0a0dc5ca1ddc54c086f3/README.md), Git blob e2888e4cad68d4902306c779147b25b6920b47bb.
- [Pinned upstream LICENSE](https://github.com/MiniMax-AI/Research/blob/ff4ea77963fd1670da4c0a0dc5ca1ddc54c086f3/LICENSE), Git blob b5815baeb24bd8f798cd20a3e3f7c71f336436bf. MiniMax-authored materials default to Apache-2.0; exceptions and third-party terms apply. GitHub's license metadata is NOASSERTION, not a blanket permission to redistribute every artifact.
- [Publisher announcement](https://www.minimax.io/blog/practical-cryptanalysis-with-minimaxs-latest-internal-model).
- [Original NSA authors' public specification, ePrint 2024/1240](https://eprint.iacr.org/2024/1240), revised 2024-09-05. ARADI is a block cipher intended for low-latency memory encryption, alongside LLAMA mode.
- [Earlier independent ARADI analysis, ePrint 2025/1227](https://eprint.iacr.org/2025/1227). Do not equate improvements to theoretical attack complexity with a novel maximum round count.

These identifiers are Git object references obtained from the upstream API, not locally recomputed SHA-256 checksums or cryptographic proof of authorship. The individual research PDFs, M4 report pages 60–61 and proof-of-concept programs were not retrieved, replayed or imported in this checkpoint. No confidential material is needed.

## Initial intelligence record

| Record | Scope | Reported evidence | Defensive interpretation |
| --- | --- | --- | --- |
| WT-CTI-0001 | ARADI reduced-round variant | Publisher reports practical results through 8 of 16 rounds | Review exact implementation parameters; do not extrapolate to full-round compromise |
| WT-CTI-0002 | ARADI higher reduced-round variants | Publisher reports theoretical improvements through 12 rounds | Security-margin review; no full-round compromise established |

Evidence state: PUBLISHER_REPORTED for both records. Full-round ARADI exposure is INCONCLUSIVE absent applicable evidence. No deployment has been identified. An algorithm name, source attribution, publicity, or an unverified record alone cannot authorize changes.

Other reported research targets for separately scoped records: HAWK, SBC-VOLE, TII McEliece challenge instances, COLM, LOCKER, ROLLO-I, Blender and Waterfall. No inference that standardized ML-KEM, ML-DSA, SLH-DSA, AES, or every similarly named algorithm is compromised.

## Defensive research design

1. Preserve bounded, manually reviewed source metadata and exact claim scope: primitive, variant, parameter set, rounds, affected versions, claim type, publication and observation dates, and immutable source references. Source authenticity, applicability and independent reproduction are different facts. Missing data is unknown.
2. Inventory only authorized local declarations, dependency metadata and approved hardware/firmware attestations; distinguish algorithm names, test fixtures, configured use and verified runtime use. Do not execute inspected code. No secret values in output.
3. Join normalized advisory records to declared assets by exact variant and parameter scope. A reduced-round result cannot be promoted to a full-round result. Unresolved aliases, missing parameters, incomplete evidence and ambiguous configurations remain INCONCLUSIVE. Out-of-scope is not a security certification.
4. Generate conditional exposure paths through explicitly declared trust and data dependencies. Mark possible impact separately from independently established exposure. No inference of live compromise.
5. Export deterministic advisory receipts with source revision, record digest, inventory digest, evidence class, scope and limitations. Receipts are evidence, never grants.
6. Future WolfAlibi integration must use a separately authorized, reviewed policy and scope-bound owner grants. Untrusted research data cannot invoke tools, mutate policy, revoke keys, rotate credentials, approve a protected effect or activate production. Quantify and HERCULES receive advisory evidence only until separately qualified.

## Qualification contract (planned, all NOT_RUN)

- Exact reduced-round match gives REVIEW_REQUIRED, not LIVE_VERIFIED.
- Full-round and other algorithm controls do not inherit a reduced-round compromise claim.
- Missing/invalid round count, unknown alias and incomplete inventory give INCONCLUSIVE.
- Publisher-reported, theoretical, synthetic and independently verified evidence are kept distinct.
- Conflicting or stale claims retain provenance; neither silently supersedes the other.
- Embedded instructions, executable content, malformed input, duplicate keys and oversized data cannot grant authority or cause external effects.
- Altered source revision, advisory scope or receipt digest is detected; source integrity alone cannot certify truth.
- Synthetic dependency chains demonstrate bounded, explainable impact paths; incomplete paths stay unknown.
- No credentials, production keys, target systems, remote execution, upstream attack artifacts, new dependencies, release workflow or production entry point.

Preservation-only checkpoint. Further implementation, qualification and any operational policy change require review under the existing project authority rules.
