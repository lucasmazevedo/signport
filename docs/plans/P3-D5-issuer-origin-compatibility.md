<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3: issuer-origin equality in the signing authorization verifier (change and compatibility)

Status: implemented in a separate draft PR, **not merged** (authorization of 20/12/2026 permits the implementation and a draft only). It narrows what the Desktop accepts; it adds no schema member, error code, store field or protocol change. `OperationalSigning` stays false.

## The change
`AuthorizationVerifier.Verify` refuses with `ORIGIN_DENIED` (detail `origin issuer`) an authorization whose `origin` is not exactly the issuer of the trusted record that verified it. It runs after the existing check of `origin` against the origin the extension reports (so that refusal and its detail `origin` are unchanged) and before the consent comparison and any consumption, in every verification of the pipeline. The authorization structure, signature verification, trust identity checks (issuer, instance, key profile, pins) and the error vocabulary are unchanged. The typed selection verifier already enforces `origin == iss`.

## Model
The approved MVP has a single canonical HTTPS App signing origin per installation, equal to its issuer (ADR-0020 MD-02; `docs/plans/MVP-product-architecture.md`). External systems redirect the signer to that origin. P3-Q12 (an application origin different from the issuer) stays open for P4 and is **not** decided here; this check is a named restriction of the current deployment model, replaceable by a reviewed per-installation set of authorized origins without a contract change.

## Compatibility inspected
- **Hub issuance:** `IssueAuthorization` sets `origin` from `installation->issuerOrigin` and the consent manifest's instance origin likewise (`ConsentManifestFactory`); an attempt recorded with another origin is refused at issuance. No code path issues `origin != iss`.
- **Protocol vectors:** `authorization-jws.vectors.json` and `authorization-jws-strict.vectors.json` use one origin for the issuer, the trust record and the sender; none has `origin` different from `iss` with the sender agreeing. The "untrusted issuer" vector is refused earlier by the instance check. Expected outcomes and details are unchanged.
- **Integration and cross-language tests:** `tests/integration/p2_signing.py`, `ReferenceConsumerTest`, `IssuedAuthorizationTest` and `InteroperabilityTest` sign with the issuer's origin.
- **A test that pinned the old acceptance:** `PipelineTests.Consent_is_given_the_record_that_verified_the_signature` signed with an origin other than the issuer (the manifest naming another trusted installation). It now varies only the manifest's `name`, which keeps its intent (consent is shown under the pinned record), and `An_origin_that_is_not_the_issuer_is_refused_before_consent_consumption_or_any_key_use` pins the refusal with no consent, consumption, key opening or signature.
- **Protocol reference verifier:** `packages/protocol/tests/support/reference-host-verifier.mjs` checks only `origin` against the sender. The Desktop is deliberately stricter; no vector has `origin != iss` with a matching sender, so no vector changes. A future P3-Q12 decision adds a rule and a vector there or replaces this check.
- **Not supported before, not supported now:** a signing page on an origin other than the issuer (the Console on the App origin is the only same-origin case and is allowed; a Console on another origin never signs). No supported legitimate configuration is broken. A deployment that signed from a different origin (none is documented) would now see `ORIGIN_DENIED`, which is the intended refusal.

## Not done here
No Hub change (a Hub test pinning `origin == iss`, and the Hub check that refuses a selection or authorization when the Console shares the App origin, belong to the Hub owner), no change to the typed selection verifier, no D5, no change to protocol 1 or 2 contracts.
