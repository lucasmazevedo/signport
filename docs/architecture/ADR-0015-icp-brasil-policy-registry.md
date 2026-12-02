# ADR-0015 — ICP-Brasil policy registry and pinned normative artifacts

Status: Accepted (02/12/2026, founder decision D-04, D-05, D-05b, D-09 and D-14). Technical gates open: E7b.2 (generation), E7c (normative validation) and E8 (VALIDAR evidence).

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
   1. a valid CMS signature over the exact LPA bytes;
   2. the signer bound to the ITI by the CNPJ in the ICP-Brasil otherName 2.16.76.1.3.3 — never by Subject/CN/OU text;
   3. a certificate fit for the role: legal-person ICP-Brasil signature certificate, digitalSignature, no restricting EKU;
   4. a PKIX path to an allowed ICP-Brasil anchor of the explicit E5 trust store (no system roots; embedded or provisioned intermediates are never anchors);
   5. strict revocation (CRL or OCSP) at the current time, from provisioned evidence or the opt-in guarded fetcher;
   6. the current time not after `nextUpdate`;
   7. the parsed content being the content that was signed.

   Mathematical verification alone authenticates nothing. Anything short of all seven is *not authenticated*.
5. **Monotonic update with authenticated state.**
   - The accepted LPA (hash, `nextUpdate`, sequence) is recorded in the existing authenticated metadata (`engine_meta`, HMAC with the metadata subkey), written under the exclusive maintenance lock in one transaction.
   - A snapshot older than the accepted one is a detected rollback and is refused. A process whose provisioned snapshot differs from the accepted one does not use it.
   - There is no tolerance after `nextUpdate`.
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
- **Residual risk:** a coordinated rollback of the whole data directory together with the configuration (an older snapshot and its older authenticated state) is **not** detected. This matches REV-02/REV-04. External anchoring is evaluated in P1.5.

## Consequences

- Operators must update the policy bundle at least every 90 days. Without it, AD-RB generation stops and policy evaluation is indeterminate.
- New policy versions require an Engine release with a new registry entry.
- P0 contracts are unchanged. P-01..P-05 stay in the backlog.

## Validation evidence

- E7a spikes S3–S6.
- E7b.1 tests (registry, artifacts, LPA authentication, monotonic state, state v2, legacy states) and targeted mutations.
- Remaining gates: E7b.2, E7c and E8.
