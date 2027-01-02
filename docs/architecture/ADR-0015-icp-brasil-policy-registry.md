# ADR-0015 — ICP-Brasil policy registry and pinned normative artifacts

Status: Accepted (02/12/2026, founder decision D-04, D-05, D-05b, D-09 and D-14). Amended 06/12/2026 (maintainer decision on review finding E7B2-R02: normative acceptance checkpoint, item 5). Technical gates open: E7c (normative validation) and E8 (VALIDAR evidence); E7b awaits external review.

## Context

SignPort must produce and evaluate ICP-Brasil PAdES signatures under an approved signature policy (SPEC §10). Policy rules and identifiers come from official artifacts published by the AC Raiz/ITI:
- the policy (PA) files;
- the signed list of approved policies (LPA);
- the root certificates.

E7a showed facts that make an implicit, download-based or library-driven approach unsafe. Details: `docs/architecture/notes/P1-E7a-icp-brasil-normative-foundation.md`; sources and hashes: `docs/references/icp-brasil/sources.json`.

- The hash inside a signature is the PA's **internal** hash. It is computed over the DER of `signPolicyHashAlg ‖ signPolicyInfo` (RFC 3125 §3.1, ETSI TR 102 272, ETSI TS 101 733 §5.8.1). It is **not** the SHA-256 of the PA file that the LPA lists (DOC-ICP-15.03 v9.1, Table A.1, note 2).
- Policies are revoked and replaced by new LPAs. AD-RB PAdES 1.2 was revoked on 23/07/2025 because its Filter/SubFilter values were encoded with a trailing space (Nota Técnica ITI nº 16/2025).
- The LPA is updated at most every 90 days and carries `nextUpdate` (DOC-ICP-15.03 Annex 3, 4.3). It is signed by an ITI legal-person certificate (4.4). It must be verified at the current time, signature and signer certificate included (7.3).
- pyHanko embeds a policy identifier "at face value" and never checks a policy.
- Redistribution rights for PA, LPA and roots are not confirmed (SPEC §23, L08).

## Decision

1. **Registry in code, immutable and versioned.**
   - **Entries.** Each entry has, as applicable:
     - identity: contract id, immutable internal id, OID, version, format;
     - period and file references: signing period, hash algorithm, internal hash, official file SHA-256, official URL;
     - generation: mandated `/Filter`/`/SubFilter`, generation profile, mandatory/forbidden signed attributes, cryptographic constraints;
     - trust: allowed trust anchors (certificate SHA-256);
     - support state.
   - **Support states** are kept apart: *known*, *generation*, *validation*, *recognized but not implemented*. *Revoked* and *expired* are evaluated at a moment against the authenticated LPA, never hard-coded as "valid".
   - **Immutability.** Entries are never removed or edited. A changed rule is a new entry, and the registry has a canonical SHA-256 recorded with every decision that used it.
2. **Normative identity has two hashes that are never interchangeable:**
   - the internal policy hash goes into the signature and is compared on validation;
   - the official file hash authenticates a provisioned PA file and is matched against the LPA's `policyDigest`.
3. **Provisioning by the operator, no implicit downloads.**
   - PA files, the LPA, its detached signature, the LPA signer's intermediate certificates and revocation evidence come from a directory whose manifest SHA-256 is pinned in configuration, like the E5 trust bundle.
   - The Engine never fetches policy artifacts during start-up, preparation, signing or validation.
   - No official file is stored in Git or shipped in distributions until L08 is cleared.
   - Each provisioned file is checked before use: size limits, exact manifest members, duplicate and ambiguous entries, strict DER, hashes against the registry, and agreement between PA, registry and LPA.
4. **LPA authentication** requires all of the following:
   1. a valid CMS signature over the exact LPA bytes (detached DER; the only other accepted forms are the two BER ones of the amendments below);
   2. the signer bound to the ITI by the CNPJ in the ICP-Brasil otherName 2.16.76.1.3.3 — never by Subject/CN/OU text;
   3. a certificate fit for the role: legal-person ICP-Brasil signature certificate, digitalSignature, no restricting EKU;
   4. a PKIX path to an allowed ICP-Brasil anchor of the explicit E5 trust store (no system roots; embedded or provisioned intermediates are never anchors);
   5. strict revocation (CRL or OCSP) at the current time, from provisioned evidence or the opt-in guarded fetcher;
   6. the current time not after `nextUpdate`;
   7. the parsed content being the content that was signed.

   Date coherence (E7B1-R01) is a separate **freshness horizon** [D]: `nextUpdate` at most 90 days after the current time, and a declared `signingTime` neither in the future nor at or after `nextUpdate`. It is not a check of the 4.3 republication interval (see the clarification below).

   Mathematical verification alone authenticates nothing. Anything short of all seven is *not authenticated*.
5. **Monotonic update with authenticated state.**
   - The accepted LPA (hash, `nextUpdate`, sequence) is recorded in the existing authenticated metadata (`engine_meta`, HMAC with the metadata subkey), written under the exclusive maintenance lock in one transaction.
   - A snapshot older than the accepted one is a detected rollback and is refused. A process whose provisioned snapshot differs from the accepted one does not use it.
   - There is no tolerance after `nextUpdate`.
   - **Normative acceptance checkpoint (E7B2-R02, amendment of 06/12/2026).** The accepted LPA is a member of the authenticated key catalog (`engine_meta['key_catalog']`, format 4). A second, logically distinct record, `engine_meta['normative_checkpoint']`, is written in the same SQLite transaction as every catalog write:
     - it binds the installation, the catalog's MAC key, the generation, the SHA-256 of the exact catalog document, the LPA sequence and the LPA hash;
     - it is authenticated under the same active key, with its own label (`normative-checkpoint\0v1\0`);
     - every read of the catalog verifies both records together.

     Tampering with, removing or restoring either record in isolation fails closed (including an earlier authenticated catalog whose key history and counters are still compatible, the case found in review), and so does a copy between installations. Nothing is ever re-initialized after a loss.
   - **Format upgrade.** Formats 1–3 are read only inside the migrating transaction (schema v3), which rewrites the catalog as format 4 with generation + 1 and writes the checkpoint. Afterwards, an earlier format fails closed, and so does an earlier format found next to a checkpoint. Key history, retired keys, nonce counters, generations, preparations, artifacts, reports and the accepted normative state are preserved. Every earlier Engine is excluded: E6 by the schema version, E3–E4 by the catalog label, the E7b.1 local build by the unknown format.
   - **Not an external anchor.** Both records live in the same database. A coordinated restore of both (or of the whole database, with or without the configuration) is **not** detected.
6. **Preparations are bound by authenticated state.**
   - Preparation state v2 records the normative identity (contract and internal id, OID, version, algorithm, internal and file hash), the generation profile, the registry hash and the LPA context.
   - At completion, the expected policy attribute is recomputed from the registry, never from the frozen attributes (no circular validation), and profile compatibility is required.
   - A different but authenticated LPA does not invalidate a pending preparation by itself. Only a revocation, expiry or missing authentication that affects that policy does.
   - Frozen attributes and ByteRange are never modified.
7. **Cryptographic validity and normative conformance stay separate.** A policy evaluation can only keep or downgrade a decision, never promote it.

## Alternatives

- **Download PA/LPA on demand:** rejected (network dependency, SSRF surface, no reproducibility, silent change).
- **Configuration-only registry (YAML/JSON):** rejected for rules. Normative rules are code under review and tests; only the artifacts are configuration.
- **Trust the policy identifier found in the signature:** rejected (circular).
- **Separate unauthenticated store for LPA state:** rejected.
- **Java DSS:** not needed (pyHanko produces the profile, spike S3).

## Security and licensing impact

- No new dependency.
- Artifacts stay out of Git and out of distributions pending L08.
- The LPA signer's CNPJ and the root fingerprints are public institutional data.
- **Residual risk:** a coordinated rollback of the whole data directory, or of both the catalog and the checkpoint, with or without the configuration, is **not** detected. This matches REV-02/REV-04. An isolated rollback of either record is detected (E7B2-R02). External anchoring is evaluated in P1.5. A completion already authorized for publication is reconciled only if the accepted state did not go back behind its authorization (ADR-0016).

## Consequences

- Operators must update the policy bundle at least every 90 days. Without it, AD-RB generation stops and policy evaluation is indeterminate.
- New policy versions require an Engine release with a new registry entry.
- P0 contracts are unchanged. P-01..P-05 stay in the backlog.

## Validation evidence

- E7a spikes S3–S6.
- E7b.1 tests (registry, artifacts, LPA authentication, monotonic state, state v2, legacy states) and targeted mutations.
- E7b.2 tests and mutations, including the R02 checkpoint (`tests/integration/test_e7b2_rollback_publication.py`, battery `mutate_e7b2r.py` series C).
- Remaining gates: E7c and E8; E7b awaits external review.

E7b security review: [P1 E7b review](notes/P1-E7b-review.md). Publication and recovery: [ADR-0016](ADR-0016-durable-publication-authorization.md).

## Amendment (2026-12-18, approved by the maintainer): attached LPA signature

The ITI republished `LPA_PAdES.p7s` on 2026-12-17 as an attached CMS in BER (indefinite lengths, segmented OCTET STRING), where the decision above and the code expected a detached DER signature. **Approved scope, and no more:** the LPA signature path (and only it) also accepts that one representation, through the bounded reader `policies/icp_brasil/lpa_cms.py`:

- the embedded content must equal, byte for byte, the provisioned LPA (itself pinned by the manifest hash);
- every signed byte (`signerInfos`, hence `signedAttrs` and the signature value) and every certificate is copied, never re-encoded; only the unsigned wrappers are re-emitted, which yields the detached form;
- the unchanged detached verification then checks digest, signature, identity, role, pinned path, strict revocation and freshness;
- anything outside the fixed grammar, over the limits, with trailing or missing data, or raising inside the reader is `LPA_SIGNATURE_MALFORMED` or `LPA_CONTENT_MISMATCH` (fail closed);
- detached DER behaves exactly as before, and generic CMS handling elsewhere is unchanged.

It adds no trust anchor and no cryptographic dependency and **activates no LPA identity**. Reviewed once independently (a model reading, not external assurance): no critical, high or medium finding. Evidence: [republication note](notes/P2-D7-lpa-republication-2026-12-17.md), [temporal note](notes/P2-D7-lpa-temporal-semantics.md).

## Amendment (2026-12-28, approved by the maintainer): detached LPA signature with BER wrappers

The ITI replaced `LPA_PAdES.p7s` again on 2026-12-28: detached, with indefinite lengths on the wrappers the signature does not cover. The code already accepted it, because the ASN.1 library reads BER, but nothing here said so and nothing bounded it. **Approved scope, and no more:** the LPA signature path (and only it) accepts that representation through the same bounded reader.

- **RFC 5652.** CMS values are BER in general, indefinite lengths included (1 and 2). The signed attributes must be DER even then (5.3), and the signature is computed over their DER encoding (5.4). Only `ContentInfo`, `[0]`, `SignedData`, `encapContentInfo` and the `certificates` set may have an indefinite length, and only those are re-emitted.
- **Signed bytes.** The LPA is hashed as provisioned. `digestAlgorithms` and `signerInfos` are copied, never re-encoded, and an indefinite or non-minimal length anywhere inside them is refused, whatever the outer encoding is.
- **Stricter than before, in all three forms:** signed attributes that are not DER (order of a SET, constructed strings, BOOLEAN values, and the full re-encoding of the attributes the library knows) are `LPA_SIGNATURE_ATTRIBUTES_INVALID`; an indefinite length under a definite outer length is `LPA_SIGNATURE_MALFORMED`, except inside the unsigned certificates and `crls`, which no decision uses unverified. **Not a complete DER validator:** a default value written out, and, inside an attribute the library does not know, a non-minimal INTEGER, a time without seconds or wrong BIT STRING padding are not detected. The signature still covers those exact bytes, and the Engine reads only contentType, messageDigest and signingTime.
- **Refused though CMS allows it:** BER, multi-byte tags or excessive size inside unsigned attributes, unknown attributes the library cannot read, a SET of mixed types inside an unknown attribute, and a signingCertificateV2 that writes out its default algorithm with NULL. Neither publication of the ITI has any of these.
- **Limits:** 64 KiB, the nesting, element and certificate bounds of the reader, and bounds on the nodes and depth visited inside what is covered.
- **Libraries:** the ASN.1 of the signature and the RSA verification stay with `asn1crypto` and `cryptography`. The reader handles the wrappers and the checks above; it parses no certificate and verifies no signature.
- **Unchanged:** signature, integrity, signer identity and role, pinned path, revocation, policy, `nextUpdate` and the freshness horizon. No anchor, no hash and no LPA identity is activated.

Without it, the published signature would be used in a form this record did not foresee, or the official basis would wait for another publication. The impact is limited to the operator's provisioning of the LPA. Evidence: [republication note, §11](notes/P2-D7-lpa-republication-2026-12-17.md).

## Clarification (2026-12-18, approved P-1): the 90-day check is a freshness horizon

The check `nextUpdate - now <= 90 days` is the Engine's **freshness horizon**, an internal bound [D]. It is distinct from the **maximum republication interval** of DOC-ICP-15.03 Annex 3, 4.3, which binds the AC Raiz, whose start the text does not define and which a verifier cannot measure (the LPA has no issue date; `signingTime` is not one). Accepting an LPA at or after the instant `nextUpdate - 90 days` shows that the LPA is fresh enough to be used then; it does not establish that its publication complied with 4.3. This is documentation only: no verdict, error code or boundary changed, and no change of temporal acceptance semantics is approved.
