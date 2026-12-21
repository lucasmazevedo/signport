<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D5 prerequisites: threat-model decision M4 and issuer-origin consistency (M4 accepted for development, 20/12/2026)

Status: **M4 (section 1) accepted by the maintainer on 20/12/2026 as the development threat-model limitation**, recorded in ADR-0019. It is not an operational risk acceptance and authorizes neither production nor real signing. Section 2 (issuer-origin) is implemented in a separate draft PR that is not merged under this authorization. D5 stays blocked until its remaining prerequisites (section 3 and the controls of section 1) are met. Related: ADR-0019 (G1), ADR-0020 (single signing origin), `docs/plans/P3-D2b-revocation-design.md` (decision M4), `docs/plans/P3-D2-contracts-host-trust.md` (issuer-origin check), `docs/plans/MVP-product-architecture.md` (P3-Q12).

## 1. Proposed threat-model decision for M4

**Decision.** For the initial development direction, the following remain **outside the G1 guarantee**, and the product must never claim resistance to them:
1. Malicious rollback of the trust store or `trust.anchor` by software running as the same operating-system user.
2. Restoration of a complete application directory (profile backup, file-history restore, synchronization client).
3. Machine or virtual-machine snapshots.
4. An administrator or any process with the user's privileges acting deliberately.

G1 keeps its stated scope: a removal committed before the release decision prevents the release of a result bound to the removed pin, and an *accidental* rollback is detected by the `store_id`, generation and anchor checks and fails closed. Detection of accidental restore is a safety net, **not** a defense against the same user, who can edit the anchor as well.

**Why this is bounded.** A rolled-back Desktop record can make the Desktop accept a key that the maintainer removed locally. It cannot make the Hub issue anything: every signing authorization is issued by the Hub, bound to attempt, document, certificate and digest, expires within minutes, and is consumed atomically online. So the residual is "a same-user attacker restores a stale local trust record and uses authorizations that the Hub still issues for a still-valid instance". That attacker already controls the user's session, browser and (for software keys) possibly the key store; the residual adds no capability that the Hub does not still gate.

**What this decision does not say.** It is not an operational risk acceptance, not a statement about hardware tokens (the PIN prompt and the token remain the control there), and not a claim about any compliance regime.

**Other controls required before production (none is implemented or claimed by this document):**
- The trust directory created with a restrictive ACL (current user only) by the installer, verified by a test, and the trust CLI refusing a directory with a wider ACL.
- The Hub able to revoke an instance (stop issuing) and to rotate the instance signing key, with a documented operator procedure, so a locally restored stale record is bounded by the Hub's side.
- Short authorization lifetimes and atomic online consumption kept as they are, with Hub-side alerting on a consumption refused as already used.
- Native consent for every signature, no PIN storage, and `OperationalSigning` and the PKCS#11 allow-list closed by default.
- Operator-facing documentation that states the limits of this section in plain words and does not describe the store as tamper-proof.
- A reviewed incident procedure for a suspected stale or stolen record (revoke at the Hub, re-enroll, rotate).
- Physical Windows 11 evidence and the hardware gates (section 3), code signing and the installer review.

**Decision (maintainer, 20/12/2026):** accepted for development and recorded in ADR-0019. D5 stays blocked until the controls above and the evidence of section 3 exist.

## 2. Minimum issuer-origin consistency change (for review; not applied)

**Rule (MVP direction, ADR-0020).** Each installation signs on **one** exact origin, equal to its issuer. Hub issuance already sets `origin` and `iss` to the same value; the Desktop signing verifier does not yet enforce it.

**Change.** In `apps/desktop/src/SignPort.Security/AuthorizationVerifier.cs`, `Verify`, immediately after the issuer/instance check and before the lifetime checks, add:

```csharp
// Deployment-model restriction (ADR-0020): one signing origin per installation, equal to its issuer.
// A reviewed P3-Q12 decision may replace this with a trusted set of origins; no schema depends on it.
if (claims.Origin != instance.Issuer)
{
    return Refuse(ErrorCodes.OriginDenied, "origin/issuer");
}
```

It runs wherever `Verify` runs (before consent and before consumption). It adds no schema field, store field or error code, and needs no migration, because `origin`, the stored issuer and the command origin share the `HttpsOrigin` form and compare ordinally. The selection verifier of ADR-0022 (stage 2) already enforces `origin == iss`.

**Tests.** Issuer B with `origin` A (accepted today, refused after, with nothing consumed); a different port, explicit `:443`, uppercase and trailing-dot variants (schema-invalid, refused earlier); `consent.instance.origin` equal to the forged origin; the "untrusted issuer" vector unchanged; `VerifierTests` and `PipelineTests` rerun; one mutant (`issuer-origin unchecked`). A Hub test pinning `origin == iss` is a separate change owned by the Hub session.

**Limits and conflicts.** The Console must not run on the App origin when selection is enabled: the Hub-side check that refuses a selection or authorization for an origin shared with the Console (P3-Q12) is a Hub change, not part of this one. External systems redirect to the App origin and do not sign directly. P3-Q12 (an application origin different from the issuer) stays open for P4 and is not decided here. This change touches the existing signature authorization verifier and so needs **its own authorization**; it is not made in this prompt.

## 3. Evidence still required before D5
Windows 11 physical evidence of the selection window (focus, keyboard, screen reader) with a real browser; real provider and token behavior with a real certificate in an authorized environment; D3's Windows human campaign (PR #90); the shipped-binary check that the distribution host refuses the inventory (O-1, `NativeHostTests` is skipped in CI without host registration); the holder policy of `docs/plans/P3-H1-holder-identity-policy.md` after its normative, legal and operational validation. None of these is produced by automated tests.
