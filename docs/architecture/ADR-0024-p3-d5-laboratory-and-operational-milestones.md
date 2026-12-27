<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0024 — P3-D5: laboratory and operational milestones, and key custody in the laboratory

Status: Accepted (27/12/2026, maintainer decision).

## Context

The D5 prerequisites list controls "required before D5" that mix what a synthetic end-to-end signature needs with what operating a signature needs. Among them, the Hub signing key protected by a KMS or HSM class control, which the readiness matrix treated as a production item.

## Decision

D5 is two milestones.

**D5-LAB.** A complete journey with a synthetic signature: PDF, Hub, extension, Desktop, consent, signature, Engine validation and download of the signed PDF. Real integration of the five components; synthetic certificates and trust only; reproducible evidence on Windows; Full Milestone CI passed.

**D5-OPERACIONAL.** Operational security requirements met; revocation per instance; the necessary physical evidence; approved trust and holder policies; explicit authorization to enable.

Concluding D5-LAB does not conclude D5, enables nothing and is not an operational risk acceptance.

**Key custody.** KMS or HSM is waived **only** for the isolated synthetic laboratory with test keys: a Hub in development or testing mode, reached as `https://localhost`, whose keys are generated for the campaign and trusted by no other installation. The requirement is unchanged for operational environments and production.

**Laboratory trust.** The laboratory has its own signing PKI, trusted only by its own Engine. Its TLS authority signs one certificate for `localhost` and its key is never stored; it is trusted for the current Windows user during a campaign, with the person's confirmation, and removed afterwards. The product's TLS and certificate policies are not changed.

**Finalization.** The Hub binds the real Engine finalization only with `SIGNPORT_LAB_FINALIZATION=true` in a development or testing installation; otherwise the port stays inert.

## Consequences

The other controls of the prerequisites apply to D5-OPERACIONAL; D5-LAB requires those the readiness matrix lists for it. `StageGates.OperationalSigning` stays false, the PKCS#11 allow-list empty, and production forbidden.

## Security and licensing impact

The `OU=SIGNPORT-SYNTHETIC` marker prevents a mistake and is not a control, since anyone who issues certificates can write it; isolation comes from the dedicated PKI, the pinned certificate and the localhost issuer. A laboratory key on disk can be copied by anyone who can read the Hub's files. It signs authorizations only for test installations; a Desktop that pins it must remove the pin after the campaign. No new dependency.
