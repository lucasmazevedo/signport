<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# H-1 and MD-09: holder identity policy (proposal, 20/12/2026)

Status: **proposal pending final normative, architectural and privacy decisions**, updated 20/12/2026 with the maintainer's product direction for the initial MVP (Prompt 38.10). Not implemented. It implements no validation, changes no public API, schema or migration, and makes no ICP-Brasil compliance claim. Examples are synthetic. Related: ADR-0022 (open decision H-1), ADR-0020 (MD-09: expected-holder verification is required before operational signing), `docs/plans/MVP-product-architecture.md` section 5, SPEC §11.

## 1. The problem
Three identities stay distinct: the **application** that asked, the **authenticated account or invited recipient** who consents, and the **certificate holder**. Choosing a certificate in the Desktop window and verifying the signature later shows that someone **held the key** of that certificate; it does not show that the holder is the account, the invitee or any person the requester expected. A successful signature is not evidence of a specific civil identity. On a shared workstation any user can pick any certificate in the profile.

## 2. Use cases
1. **Personal self-signing.** A person uploads a document and signs it with their own certificate.
2. **Invited signer.** A person is invited by a verified e-mail address; the account and the certificate holder are different concepts.
3. **Developer integration.** An application may require a specific CPF or CNPJ for a request (for example a customer it identified earlier).

## 3. Policy modes evaluated
| Mode | Meaning | Establishes | Does not establish |
|---|---|---|---|
| `certificate_holder` | any certificate the signer selects; the holder is recorded and shown | who held the key and what the certificate says | that the holder is the account, the invitee or anyone expected |
| `expected_cpf` | the natural-person certificate's CPF equals the requested CPF | the certificate was issued to that CPF (when the chain validates) | that the person at the keyboard is that person; legal capacity |
| `expected_cnpj` | the legal-person certificate's CNPJ equals the requested CNPJ | the certificate was issued to that organization | who the signing representative is; their powers |

`certificate_holder` is appropriate for **self-signing** (the signer is the requester and sees the holder). For **invitations** it may be used only under explicit conditions: the requester chooses it knowingly (no silent default), the signer is shown that no holder match is enforced, and the audit record states "holder not matched". It must never be presented as identity verification.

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
Self-signing: the signer sees the holder summary (kind, masked document with at most three digits, issuer name) before confirming. Invited or integrated, expected mode: the signer sees "O certificado precisa pertencer ao titular informado pela solicitação" and, on a mismatch, "O certificado selecionado não corresponde ao titular esperado. Escolha outro certificado." without the expected or the actual document number. The requester sees only the outcome code. `certificate_holder` on an invitation shows the signer "Nenhuma verificação do titular é exigida por esta solicitação".

## 7. Data model and API impact (proposal; nothing is changed here)
- A request-level `holder_policy`: `{ "mode": "certificate_holder" }` or `{ "mode": "expected_cpf" | "expected_cnpj", "value": "<digits>" }`. For invited signers created through the public API the mode would be **required** (no default), so a developer decides explicitly; self-signing defaults to `certificate_holder`. The public API contract (`hub-public.v1.yaml`, owned by the MVP-3 session) is **not** modified by this proposal; the field is an additive change for that session to adopt.
- **Storage:** matching needs equality only, so the expected value is stored as a keyed hash (HMAC-SHA-256 with a per-tenant secret kept outside the database), not in clear; a masked display form (at most three visible digits) is stored separately if the interface must show it. Where the raw value must be kept (for example to re-show or export), it is encrypted at rest with a tenant key, and that need is itself a decision. The certificate's own identifier is compared in memory and not stored; the audit records the result and the request id, not the number.
- **Audit and logs:** result codes only; no CPF, CNPJ, name or DER in any log; the SHA-256 of the DER already recorded by ADR-0022 is a stable identifier with a stated retention.
- **Retention:** the expected value is deleted when the request reaches a terminal state plus a period to be fixed with the retention decision (MD-10); no retention is promised here.
- **Normalization:** digits only, punctuation removed, length and check digits validated before storage; a value that does not validate is refused at creation. The CNPJ format is changing (alphanumeric identifiers are being introduced); the exact rule needs review before `expected_cnpj` is enabled.
- **Cross-tenant isolation:** the keyed hash is per tenant (the same CPF in two tenants differs); a request's policy and its outcome are visible only inside the tenant.
- **Certificate renewal:** the same person's renewed certificate has the same CPF or CNPJ and matches; a certificate of another holder never does. **Account recovery:** recovery or an e-mail change does not change the expected value or relax the policy. **Shared workstations:** an expected mode prevents signing with another person's certificate; `certificate_holder` does not.

## 8. Maintainer direction for the initial MVP (20/12/2026) and the policy it gives
| Journey | Mode | Notes |
|---|---|---|
| Personal self-signing | `certificate_holder` | the signer sees the actual certificate holder; no match with the account owner is claimed |
| Invitation to another natural person | `expected_cpf` | the requester supplies the CPF; enforced by the Hub with the Engine's validated certificate processing |
| API-created invitation to another natural person | `expected_cpf` | the mode is required in the request; there is no default |
| Invitation without verifying the holder | **deferred** | for a later evaluation; not offered in the MVP |
| `expected_cnpj` | **deferred** | needs the Engine extractor and the legal review |
| Corporate representation, powers of attorney | **deferred** | out of the MVP |

A verified e-mail address establishes control of a mailbox, **not civil identity**: it is never a substitute for the expected holder. A `certificate_holder` journey must show the certificate holder as read from the validated certificate and must never state or imply that it has been matched with the account owner.

### 8.1 Check against SPEC section 11 and MD-09 (conflict, stated precisely)
SPEC HUB-04 binds a request to an "expected holder", CLOUD-02 requires "validate the holder before signing" and the failure table of §11 blocks "titular divergente"; MD-09 (ADR-0020) requires expected-holder verification before operational signing.
- **`expected_cpf` conforms:** there is an expected holder, it is verified from the validated certificate, and a mismatch blocks.
- **`certificate_holder` does not satisfy the literal text:** with no expected holder there is nothing to diverge from, so the check is trivially true. Presenting it as the §11 verification would weaken the requirement. It can be adopted only through an explicit, human-approved **amendment of MD-09** (and a SPEC note on HUB-04 and CLOUD-02) that defines the self-signing exception in these words: the expected holder is the person who owns the certificate they select and who confirms it in the interface; no independent match with the account is claimed or implied. **Decision required (maintainer):** approve that amendment, or require `expected_cpf` for self-signing as well (the signer would state their own CPF, which is an assertion and adds only the check that the certificate is the one they said). Until decided, operational signing in `certificate_holder` mode is not authorized, and no existing mandatory holder-mismatch requirement is relaxed by this proposal.
- **Invitations:** an invitation without `expected_cpf` would fail §11 by construction, which is why it is deferred rather than offered with a warning.

### 8.2 Enforcement responsibilities
- **Engine:** the only source of the certificate's identity: it parses the DER the Hub passes (D-12 rules), validates the chain against the configured bundle and returns a status without the number in logs.
- **Hub:** stores the policy and the expected value in the protected form, calls the Engine, applies the comparison, and refuses. It is the enforcement point; nothing else decides.
- **Desktop and extension:** transport the certificate and show the holder summary; they decide nothing about identity, and their labels are never an input to the comparison.
- **Page and App:** present the outcome; their assertions are never an input.

### 8.3 Checks, missing and ambiguous identity
Pre-authorization (before the Engine preparation and any signing authorization) and pre-publication (on the certificate that the verified signature is bound to) as in section 5, for the `expected_cpf` mode. For `certificate_holder` the Hub records the certificate's validated holder summary for the audit and the signer's confirmation, and publishes nothing under it before the signature check. Identity that is missing, all-zero, ambiguous, malformed, from the wrong OID or from an unvalidated chain is a refusal in `expected_cpf`; in `certificate_holder` the summary shows "titular não identificado" and the signer is told the identity could not be read, without a claim of a match.

### 8.4 Data minimization, retention and protection
The expected CPF is stored only as the tenant-keyed hash plus a masked display form (at most three digits visible), unless a decision requires the raw value (then encrypted at rest with a tenant key and logged as an exception); the certificate's number is compared in memory and not stored; audit and logs keep outcome codes and request ids only; the retention of the expected value is the terminal state of the request plus the period of the MD-10 decision, and nothing is promised before it; failure messages to the signer and the requester never contain the expected or actual number.

### 8.5 Shared workstation, corporate certificates
On a shared workstation `expected_cpf` stops one person from signing with another's certificate; `certificate_holder` does not, and the signer is the only control (the holder is displayed). Certificates issued to organizations are **not** accepted for `expected_cpf` (the responsible person's CPF in a legal-person certificate is not the holder's), and are not offered in `certificate_holder` journeys for personal signing without a separate decision; corporate use stays deferred.

### 8.6 API compatibility and migration impact
This proposal changes nothing now. When adopted: the public API would add a required `holder_policy` for invitations (an additive field that the MVP-3 contract owner must adopt; the contract file is not touched here), and an invitation created without it would be refused rather than defaulted; existing requests created before adoption have no expected holder and must not reach operational signing until they are given one (a migration to be designed with the Hub owner, not performed here).

## 9. Alternatives
Compare the account's verified name or e-mail with the certificate (weak: names differ and an e-mail is not in the certificate). Ask the signer to type the CPF (an assertion, not a source). Accept the CPF read by the browser or Desktop (untrusted). Skip the check and rely on the signature (does not identify a person). Match a representative's CPF in an organization certificate (rejected by D-12). Offer unverified-holder invitations with a warning (rejected for the MVP: contradicts §11).

## 10. Deterministic test matrix (proposed)
Engine and Hub, synthetic PKI only: PF certificate with the CPF, equal and different; PF with all-zero CPF; PF with a malformed or duplicated `3.1`; PJ certificate with `3.4` carrying a CPF and an `expected_cpf` request (must refuse); Subject containing a CPF text but no otherName (refuse); chain that does not validate; revocation evidence unavailable; Engine failure; certificate renewed with the same CPF; two tenants with the same CPF; the page or the Desktop label claiming another identity; mismatch at receipt and at publication; an invitation without `holder_policy` (refused); `certificate_holder` shows the holder and never a match claim; no number in any log, audit row or error; the expected value stored only as the keyed hash. Mutations: policy skipped; CPF taken from `3.4`; from the Subject; mismatch treated as a warning; check at one point only; comparison on a truncated value; default `certificate_holder` for an invitation.

## 11. Decisions required
**Maintainer, before the MVP-4b build:** the MD-09 amendment for self-signing (section 8.1) or the alternative; the exact `certificate_holder` wording. **Before real signatures, normative and legal review** of what CPF matching establishes for each use, representatives and mandates, the LGPD basis and retention for the expected value, and of the alphanumeric CNPJ for the later `expected_cnpj`. Engineering cannot settle these, and no ICP-Brasil compliance statement is made here.
