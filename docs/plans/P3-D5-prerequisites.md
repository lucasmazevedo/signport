<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D5 prerequisites: threat-model decision M4 and issuer-origin consistency (M4 accepted for development, 20/12/2026)

Status: **M4 (section 1) accepted by the maintainer on 20/12/2026 as the development threat-model limitation**, recorded in ADR-0019. It is not an operational risk acceptance and authorizes neither production nor real signing. Section 2 (issuer-origin) was integrated in #109 (8acced8). D5 stays blocked until the controls required before D5 (section 1) and the evidence of section 3 are in place; production needs the additional controls listed there. Related: ADR-0019 (G1), ADR-0020 (single signing origin), `docs/plans/P3-D2b-revocation-design.md` (decision M4), `docs/plans/P3-D2-contracts-host-trust.md` (issuer-origin check), `docs/plans/MVP-product-architecture.md` (P3-Q12).

See the [D5 readiness matrix](P3-D5-readiness-matrix.md) for the status of each control.

**Amendment 27/12/2026 ([ADR-0024](../architecture/ADR-0024-p3-d5-laboratory-and-operational-milestones.md)).** D5 is two milestones, D5-LAB (synthetic) and D5-OPERACIONAL. The controls and evidence below apply to D5-OPERACIONAL; the KMS or HSM class protection of the Hub signing key is waived for the isolated synthetic laboratory with test keys only.

## 1. Threat-model decision for M4 (accepted for development)

**Decision.** For the initial development direction, the following remain **outside the G1 guarantee**, and the product must never claim resistance to them:
1. Malicious rollback of the trust store or `trust.anchor` by software running as the same operating-system user.
2. Restoration of the complete trust directory (profile backup, file-history restore, synchronization client), deliberate or accidental: both files return together and agree.
3. Machine or virtual-machine snapshots.
4. An administrator or any process acting deliberately with the user's privileges.
5. A rollback of the store after a crash between the store rename and the anchor write (D2b design section 5).

**What is kept.** A rollback of the store file *alone* (an older `trust.json` next to the current anchor) is detected and fails closed: a safety net against accidents, not a defense against the same user. G1 keeps its stated scope: a removal committed before the release decision prevents the release of a result bound to the removed pin. Removal followed by re-enrollment: an operation (signing or selection) whose first verification came before the removal is refused afterwards because the `pin_id`s change (for selection through the disclosure gate, which is not G1). A fresh presentation of an unexpired authorization after the same key is re-enrolled is verified again and is bounded only by Hub-side single consumption (signing) or single receipt acceptance (selection). None of this holds against a same-user rollback.

**Why the residual is bounded, and the limits of that argument.** For **signing, against an honest Hub**, a stale local record cannot make the Hub issue anything: every authorization is issued by the Hub, bound to attempt, document, certificate and digest, short-lived and consumed atomically online before `signHash`. The limits:
- (a) *Selection.* A selection authorization is not consumed before disclosure (ADR-0022): a restored stale record lets the Desktop release the leaf and intermediates (name and CPF or CNPJ) to the authorized origin under a key that was removed locally. The bounds are the consent window, the 180 s lifetime and `origin == iss`; the Hub accepts one receipt only afterwards.
- (b) *Outstanding authorizations.* Stopping issuing does not cover unexpired signing authorizations or selection authorizations already issued: revocation must also refuse their consumption and receipts, or the window (up to 300 s plus 30 s skew for signing, 180 s plus skew for selection) is the stated residual. A local removal does not inform the Hub.
- (c) *Planted records.* A same-user attacker can write any record, including one for an issuer they control, whose consume endpoint is then their own. The Hub bound holds only for records naming the honest Hub with its domain and TLS intact and a Hub that refuses unknown or retired-`kid` tokens. Against the same user the remaining controls are native consent (which shows the browser-supplied origin) and, for tokens, the token itself; such an attacker can already write the store and use software keys without SignPort.
- (d) *Offline use.* The argument requires that no offline or deferred consumption mode exists. That is an invariant any future change must keep.

**What this decision does not say.** It is not an operational risk acceptance and not a statement about any compliance regime. For hardware tokens, the token's own PIN handling (a PIN-pad reader where available) bounds key use; a PIN typed on the keyboard is not a control against the same user.

**Controls required before D5** (a gate on the signing relay; none is implemented or claimed here):
- The trust directory, `trust.anchor`, `trust.lock` and temporary files created with a restrictive ACL (current user only), owner checked, reparse points, junctions and symlinks refused, kept in non-roaming LocalAppData; the check runs in the browser-launched host at every read and not only in the trust CLI. An ACL protects against other users, never against the same user.
- The Hub able to stop issuing for an instance **and** to refuse consumption and receipts for outstanding and retired-`kid` tokens, with key rotation and a documented operator procedure; the Hub signing key protected (KMS or an HSM-class control).
- Short authorization lifetimes, atomic online consumption and no offline consumption mode, as in (d); the Hub enforces `exp` with its own clock.
- Hub audit that is append-only or tamper-evident, with alerts for receipts on unknown or superseded `jti`, consumption under a revoked instance or retired `kid`, and "already used"; Desktop logs stay redacted.
- Native consent for every signature, no PIN storage, `OperationalSigning` and the PKCS#11 allow-list closed by default.
- A store that fails closed is reported to the operator as an inconsistency (possible tampering), never silently recovered.

**Controls required before production** (in addition): the trust directory out of roaming profiles, folder redirection and sync clients, with a documented profile restore that requires `trust recover` and re-enrollment; a signed update channel, refusal to downgrade to host binaries built before the gate, and integrity of the native-messaging host registration (the HKCU path and `allowed_origins`, both writable by the same user); per-user store isolation on terminal servers and fast user switching, cross-referenced to the holder policy H-1; an incident procedure for a suspected stale or stolen record (revoke at the Hub, re-enroll, rotate); operator documentation that states these limits plainly and never calls the store tamper-proof; physical Windows 11 evidence and the hardware gates (section 3), code signing and the installer review.

**Decision (maintainer, 20/12/2026):** accepted for development and recorded in ADR-0019. D5 stays blocked until the controls above and the evidence of section 3 exist.

## 2. Minimum issuer-origin consistency change (implemented in #109)

**Rule (MVP direction, ADR-0020).** Each installation signs on **one** exact origin, equal to its issuer. Hub issuance already sets `origin` and `iss` to the same value; the Desktop signing verifier enforces it before consent and consumption.

**Change.** In `apps/desktop/src/SignPort.Security/AuthorizationVerifier.cs`, `Verify`, immediately after the issuer/instance check and before the lifetime checks:

```csharp
// Deployment-model restriction (ADR-0020): one signing origin per installation, equal to its issuer.
// A reviewed P3-Q12 decision may replace this with a trusted set of origins; no schema depends on it.
if (claims.Origin != instance.Issuer)
{
    return Refuse(ErrorCodes.OriginDenied, "origin issuer");
}
```

It runs wherever `Verify` runs (before consent and before consumption). It adds no schema field, store field or error code, and needs no migration, because `origin`, the stored issuer and the command origin share the `HttpsOrigin` form and compare ordinally. The selection verifier of ADR-0022 (stage 2) already enforces `origin == iss`.

**Tests.** Issuer B with `origin` A (refused with nothing consumed); a different port, explicit `:443`, uppercase and trailing-dot variants (schema-invalid, refused earlier); `consent.instance.origin` equal to the forged origin; the "untrusted issuer" vector unchanged; `VerifierTests` and `PipelineTests` rerun; one mutant (`issuer-origin unchecked`). A Hub test pinning `origin == iss` is a separate change owned by the Hub session.

**Limits and conflicts.** The Console must not run on the App origin when selection is enabled: the Hub-side check that refuses a selection or authorization for an origin shared with the Console (P3-Q12) is a Hub change, not part of this one. External systems redirect to the App origin and do not sign directly. P3-Q12 (an application origin different from the issuer) stays open for P4 and is not decided here. This change touches the existing signature authorization verifier and so needs **its own authorization**; it is not made in this prompt.

## 3. Evidence still required before D5
Windows 11 physical evidence of the selection window (focus, keyboard, screen reader) with a real browser; real provider and token behavior with a real certificate in an authorized environment; D3's Windows human campaign (PR #90); the check that a signed and installed distribution binary refuses the inventory (O-1; the registration test of `NativeHostTests` already runs on the Windows CI job against the build output, with 0 skipped, so the evidence still missing is the signed, installed artifact); the holder policy of `docs/plans/P3-H1-holder-identity-policy.md` after its normative, legal and operational validation. None of these is produced by automated tests.
