<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# H-1 and MD-09: holder identity policy (proposal, 20/12/2026)

Status: **proposed for evaluation**, not decided, not implemented. It implements no validation, changes no public API, schema or migration, and makes no ICP-Brasil compliance claim. Examples are synthetic. Related: ADR-0022 (open decision H-1), ADR-0020 (MD-09: expected-holder verification is required before operational signing), `docs/plans/MVP-product-architecture.md` section 5, SPEC §11.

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

## 8. Recommended MVP policy
Self-signing: `certificate_holder`, with the holder shown. Invited signer: the requester must choose; `expected_cpf` (natural-person certificates, CPF from the validated certificate) is the recommended mode where the requester knows the person; `certificate_holder` is allowed only with the acknowledgement and wording above. `expected_cnpj` and any representative scenario stay disabled until the Engine extractor and the legal review exist. All modes fail closed, none is described as legally sufficient.

## 9. Alternatives
Compare the account's verified name or e-mail with the certificate (weak and unreliable: names differ, e-mail is not in the certificate). Ask the signer to type the CPF (an assertion, not a source). Accept the CPF read by the browser or Desktop (untrusted). Skip the check and rely on the signature (does not identify a person). Match a representative's CPF in an organization certificate (rejected by D-12).

## 10. Deterministic test matrix (proposed)
Engine and Hub, synthetic PKI only: PF certificate with the CPF, equal and different; PF with all-zero CPF; PF with a malformed or duplicated `3.1`; PJ certificate with `3.4` carrying a CPF and an `expected_cpf` request (must refuse); PJ with the CNPJ, equal and different (once enabled); PF certificate against `expected_cnpj` (refuse); Subject containing a CPF text but no otherName (refuse); chain that does not validate; revocation evidence unavailable; Engine failure; certificate renewed with the same CPF; two tenants with the same CPF; the page or the Desktop label claiming another identity; mismatch at receipt and at publication; no number in any log, audit row or error; expected value stored only as the keyed hash. Mutations: policy skipped; CPF taken from `3.4`; from the Subject; mismatch treated as a warning; check only at one of the two points; comparison on a truncated value.

## 11. Decisions required
Before MVP-4b: the invited-signer default (required mode and its wording); `expected_cpf` as the MVP mode; the storage form of the expected value; the Hub's refusal point (before preparation). Before real signatures: **normative and legal review** of what CPF or CNPJ matching establishes for each use, of representatives and mandates, of the alphanumeric CNPJ, of the LGPD basis and retention for the expected value, and of whether `certificate_holder` is acceptable for invitations in any regulated flow. These cannot be settled by engineering alone, and no ICP-Brasil compliance statement is made here.
