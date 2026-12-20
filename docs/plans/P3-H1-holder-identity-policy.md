<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# H-1 and MD-09: holder identity policy (proposal, 20/12/2026)

Status: **proposal pending final normative, architectural and privacy decisions**, revised 20/12/2026 with the maintainer's product direction for the initial MVP (Prompt 38.10.1: `expected_cpf` for every operational natural-person journey; a technical direction, not legal approval). Not implemented. It implements no validation, changes no public API, schema or migration, and makes no ICP-Brasil compliance claim. Examples are synthetic. Related: ADR-0022 (open decision H-1), ADR-0020 (MD-09: expected-holder verification is required before operational signing), `docs/plans/MVP-product-architecture.md` section 5, SPEC §11.

## 1. The problem
Three identities stay distinct: the **application** that asked, the **authenticated account or invited recipient** who consents, and the **certificate holder**. Choosing a certificate in the Desktop window and verifying the signature later shows that someone **held the key** of that certificate; it does not show that the holder is the account, the invitee or any person the requester expected. A successful signature is not evidence of a specific civil identity. On a shared workstation any user can pick any certificate in the profile.

## 2. Use cases
1. **Personal self-signing.** A person uploads a document and signs it with their own certificate.
2. **Invited signer.** A person is invited by an e-mail address; the account, the declared CPF and the certificate holder are different concepts (section 8.2).
3. **Developer integration.** An application may require a specific CPF or CNPJ for a request (for example a customer it identified earlier).

## 3. Policy modes evaluated
| Mode | Meaning | Establishes | Does not establish |
|---|---|---|---|
| `certificate_holder` | any certificate the signer selects; the holder is recorded and shown | who held the key and what the certificate says | that the holder is the account, the invitee or anyone expected |
| `expected_cpf` | the natural-person certificate's CPF equals the requested CPF | the certificate was issued to that CPF (when the chain validates) | that the person at the keyboard is that person; legal capacity |
| `expected_cnpj` | the legal-person certificate's CNPJ equals the requested CNPJ | the certificate was issued to that organization | who the signing representative is; their powers |

Under the revised MVP direction (section 8) `certificate_holder` is **deferred for operational signing**: it has no expected holder and so does not satisfy SPEC §11 and MD-09. The table above is kept as the analysis of the modes; it must never be presented as identity verification.

## 4. Where the identity may come from (trusted source)
- **Only the Engine's parsing of the certificate DER that the Hub received and validated**, never the browser label, the Desktop's masked label, the page, the request body or free certificate text (Subject, CN, OU). The Engine already has the discipline for it (`apps/engine/src/signport_engine/policies/icp_brasil/holder.py`, decision D-12): the CPF of a natural person is read only from the single `2.16.76.1.3.1` otherName of a PF certificate, never from `2.16.76.1.3.4` (the responsible person of a legal-person certificate) and never from the Subject; a certificate carrying any PJ identifier is not a PF certificate; duplicated, contradictory, malformed or all-zero values yield no CPF; check digits decide only well-formedness. A CNPJ extractor with the same rules (from `2.16.76.1.3.3` of a PJ certificate) does not exist as a general function (the LPA policy reads that OID for the ITI only) and would be new Engine code, to be written under the same discipline.
- The identity is meaningful **only if the chain validates** against the configured trust bundle (a structurally well-formed CPF in an untrusted certificate proves nothing); the decision uses the Engine's existing assessment, with a client-supplied root never an anchor.
- **Natural-person, organization and representative certificates are different cases.** A natural-person certificate identifies its holder by CPF. An organization certificate identifies the organization by CNPJ and names a responsible person: an `expected_cpf` request must **not** be satisfied by the responsible person's CPF in an organization certificate (D-12), and an `expected_cnpj` request is not satisfied by a natural-person certificate. Signing as a representative with powers (mandate, procuração) is a separate legal concept and **out of the MVP**.

## 5. Policy timing and fail-closed behavior
1. **At request creation** the Hub records the mode and, for an expected mode, the expected value in the protected form of section 7.
2. **After the receipt of the selection (ADR-0022) and before the Engine preparation or any signing authorization,** the Hub has the Engine inspect and validate the DER and applies the policy. A mismatch, a missing, malformed, ambiguous or unverifiable identity, an unvalidated chain, or an Engine failure ends in refusal: **no preparation, no signing authorization**. Never "proceed and warn".
3. **Before publication,** the policy is checked again on the certificate that the verified signature is bound to (the signature check proves the key belongs to that certificate; the identity check proves what the certificate says). A published document never rests on a certificate that was not matched when a match was required.
4. A mismatch is a terminal, explained state for that attempt; the request stays open for a new attempt by the intended signer. Changing the expected value is an action of the requester, never of the signer.

## 6. User experience
Every operational journey, including self-signing, is an expected-holder journey: the signer sees "O certificado precisa pertencer ao titular informado pela solicitação" and, on a mismatch, "O certificado selecionado não corresponde ao titular esperado. Escolha outro certificado." without the expected or the actual document number. The signer also sees the holder summary (kind, masked document with at most three digits, issuer name) before confirming. The requester sees only the outcome code. The text calls the value "titular esperado informado", never "identidade verificada" (section 8.2).

## 7. Data model and API impact (proposal; nothing is changed here)
- A request-level `holder_policy`: `{ "mode": "expected_cpf", "value": "<digits>" }` (`expected_cnpj` and `certificate_holder` are deferred, section 8). The field would be **required** for every operational request, including self-signing and API-created ones, with no default. The public API contract (`hub-public.v1.yaml`, owned by the MVP-3 session) is **not** modified by this proposal; the field is an additive change for that session to adopt.
- **Storage:** matching needs equality only, so the expected value is stored as a keyed hash (HMAC-SHA-256 with a per-tenant secret kept outside the database), not in clear; a masked display form (at most three visible digits) is stored separately if the interface must show it. Where the raw value must be kept (for example to re-show or export), it is encrypted at rest with a tenant key, and that need is itself a decision. The certificate's own identifier is compared in memory and not stored; the audit records the result and the request id, not the number.
- **Audit and logs:** result codes only; no CPF, CNPJ, name or DER in any log; the SHA-256 of the DER already recorded by ADR-0022 is a stable identifier with a stated retention.
- **Retention:** the expected value is deleted when the request reaches a terminal state plus a period to be fixed with the retention decision (MD-10); no retention is promised here.
- **Normalization:** digits only, punctuation removed, length and check digits validated before storage; a value that does not validate is refused at creation. The CNPJ format is changing (alphanumeric identifiers are being introduced); the exact rule needs review before `expected_cnpj` is enabled.
- **Cross-tenant isolation:** the keyed hash is per tenant (the same CPF in two tenants differs); a request's policy and its outcome are visible only inside the tenant.
- **Certificate renewal:** the same person's renewed certificate has the same CPF or CNPJ and matches; a certificate of another holder never does. **Account recovery:** recovery or an e-mail change does not change the expected value or relax the policy. **Shared workstations:** `expected_cpf` prevents signing with another person's certificate.

## 8. Maintainer direction for the initial MVP (revised 20/12/2026, Prompt 38.10.1) and the policy it gives
This section replaces the earlier direction, which allowed `certificate_holder` for personal self-signing. The revised direction is a **technical direction only**: it is not legal approval, and it leaves the remaining normative, legal and operational validation listed in section 11 open.

| Journey | Mode | Notes |
|---|---|---|
| Personal self-signing (operational, natural person) | `expected_cpf` | the signer declares their own CPF when creating the request; the Hub enforces it against the Engine's validated certificate processing |
| Invitation to another natural person | `expected_cpf` | the requester supplies the CPF; same enforcement |
| API-created invitation | `expected_cpf` | the field is required in the request; there is no default |
| `certificate_holder` without an expected identity | **deferred** | not offered for operational signing; may return only through a decision that amends MD-09 |
| Invitation without verifying the holder | **deferred** | contradicts SPEC §11; not offered |
| `expected_cnpj` | **deferred** | needs the Engine extractor and the legal review |
| Organization representation, powers of attorney | **deferred** | out of the MVP |

### 8.1 Conformance with SPEC section 11 and MD-09
SPEC HUB-04 binds a request to an "expected holder", CLOUD-02 requires "validate the holder before signing", the failure table of §11 blocks "titular divergente", and MD-09 (ADR-0020) requires expected-holder verification before operational signing. Every operational natural-person journey above has an expected holder and a mismatch blocks, so the revised direction **preserves SPEC §11 and MD-09 as written**. No mandatory holder-mismatch refusal is weakened, and no amendment of MD-09 or of the SPEC is proposed. Dropping `certificate_holder` from operational signing removes the conflict recorded in the earlier revision (a mode with no expected holder cannot diverge from anything).

### 8.2 Five things that must not be confused
| Concept | What it is | What it is not |
|---|---|---|
| **Declared expected CPF** | a value typed by the requester (the signer, in self-signing) | a verified fact; a self-declared CPF is an assertion and **does not establish a verified account identity** |
| **Verified account identity** | evidence the platform holds that this account belongs to a civil person (a future KYC or identity-proofing decision) | established by a verified e-mail, by a declared CPF or by a name; it is **not provided by this MVP** |
| **Certificate holder identity** | the CPF in the single `2.16.76.1.3.1` otherName of a validated PF certificate, read by the Engine | the Subject text, a browser or Desktop label, or the responsible person's CPF in a legal-person certificate |
| **Proof of possession of the signing key** | the later verification that the returned signature verifies under the selected certificate's public key (ADR-0022) | proof of who the holder is, nor that the holder is the person typing; the selection receipt proves nothing about possession |
| **Legal authority to represent another person** | a mandate, a procuração or the powers of an organization | anything established by a CPF match; **out of the MVP** |

What `expected_cpf` establishes: the selected certificate, once its chain validates, was issued to the CPF that the requester declared, and the signature was made with that certificate's key. In self-signing it adds only the check that the certificate is the one the signer said they would use; it does not tell the platform who the signer is. A verified e-mail address establishes control of a mailbox, **not civil identity**, and is never a substitute for the expected holder. Any user-facing text must say "titular esperado informado" and must not say "identidade verificada" for the declared value.

### 8.3 Enforcement responsibilities
- **Engine:** the only source of the certificate's identity: it parses the DER the Hub passes (D-12 rules), validates the chain against the configured bundle and returns a status; the number never goes to logs.
- **Hub:** stores the policy and the expected value in the protected form, calls the Engine, applies the comparison and refuses. It is the enforcement point and nothing else decides.
- **Desktop and extension:** transport the certificate and show the holder summary; they decide nothing about identity, and their labels are never an input to the comparison.
- **Page and App:** present the outcome; their assertions are never an input.

### 8.4 Checks, comparison and failure handling
- **When:** before the Engine preparation and any signing authorization (on the certificate in the selection receipt), and again before publication (on the certificate that the verified signature is bound to), as in section 5. **Revalidation** also applies when the signer selects a different certificate, when the attempt is retried, and when the request is reopened: a past match is never inherited by another attempt or another certificate.
- **Comparison:** exact equality of the 11 digits after normalization of the requester's input, read in memory by the Hub from the Engine's result; no prefix, truncated, masked or Subject-based comparison; the mask shown to people never feeds the comparison.
- **Failure handling:** a mismatch, an absent, all-zero, ambiguous, malformed or wrong-OID identity, an unvalidated chain, unavailable revocation evidence or an Engine failure all end in refusal with no preparation and no authorization, a terminal explained state for that attempt, and the request stays open for a new attempt. The signer is told only that the certificate does not match the expected holder (or that the identity could not be read), never the expected or the actual number. A refusal never falls back to another mode.
- **Duplicate and homonym cases:** two tenants may expect the same CPF; the expected value is scoped by tenant and request and never shared across them.

### 8.5 Data minimization, retention and protection
The expected CPF is stored only as a tenant-keyed hash plus a masked display form (at most three digits visible), unless a decision requires the raw value (then encrypted at rest with a tenant key and logged as an exception). The certificate's number is compared in memory and not stored. Audit and logs keep outcome codes and request ids only. The retention of the expected value is the terminal state of the request plus the period of the MD-10 decision, and nothing is promised before it. Collecting a CPF is personal-data processing whose lawful basis and notice are a decision of the data controller (section 11); this document implements no collection, no storage and no API.

### 8.6 Shared workstation, corporate certificates
On a shared workstation `expected_cpf` stops one person from signing with another's certificate. Certificates issued to organizations are **not** accepted for `expected_cpf` (the responsible person's CPF in a legal-person certificate is not the holder's); corporate use stays deferred.

### 8.7 API compatibility and migration impact
This proposal changes nothing now. When adopted: the public API would require an expected-holder field for every operational request, including self-signing and API-created ones, with no default; the contract is owned by MVP-3 and is not touched here. Requests created before adoption have no expected holder and must not reach operational signing until they are given one (a migration to be designed with the Hub owner, not performed here).

## 9. Alternatives
Compare the account's verified name or e-mail with the certificate (weak: names differ and an e-mail is not in the certificate). Accept the CPF read by the browser or Desktop (untrusted). Skip the check and rely on the signature (does not identify a person). Match a representative's CPF in an organization certificate (rejected by D-12). Offer `certificate_holder` for self-signing under an MD-09 amendment (the earlier proposal; deferred by the maintainer, and not needed while `expected_cpf` is required). Offer unverified-holder invitations with a warning (rejected: contradicts §11).

## 10. Deterministic test matrix (proposed)
Engine and Hub, synthetic PKI only: PF certificate with the CPF, equal and different; PF with all-zero CPF; PF with a malformed or duplicated `3.1`; PJ certificate with `3.4` carrying a CPF and an `expected_cpf` request (must refuse); Subject containing a CPF text but no otherName (refuse); chain that does not validate; revocation evidence unavailable; Engine failure; certificate renewed with the same CPF; two tenants with the same CPF; the page or the Desktop label claiming another identity; mismatch at receipt and at publication; a different certificate selected on retry (revalidated); a request, including self-signing and API-created, without the expected-holder field (refused); no number in any log, audit row or error; the expected value stored only as the keyed hash. Mutations: policy skipped; CPF taken from `3.4`; from the Subject; mismatch treated as a warning; check at one point only; comparison on a truncated value; a default mode for any request; a fallback to another mode after a refusal.

## 11. Remaining validation and decisions
This direction is **not legal approval and not an ICP-Brasil compliance statement**. Open before MVP-4b is built: the exact user-facing wording (declared value versus verified identity). Open before real signatures, with normative, legal and operational owners: what CPF matching establishes for each use; the LGPD basis, notice and retention for the expected value; representatives and mandates; whether a future verified-identity source (KYC) is wanted; the alphanumeric CNPJ for a later `expected_cnpj`; and the migration of requests created before adoption. Engineering cannot settle these.
