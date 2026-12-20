<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D4: P2 regression matrix, D-2, cooldown and origin evaluation (design record, 19/12/2026)

Companion of ADR-0022 (decision D-1) and `P3-D4-contracts.md`. Design only: no campaign is run, no hardware is used, no code changes.

## 1. Maintainer directions recorded
- **D-2.** The existing error vocabulary stays for this stage. The UI must treat `INTERNAL_ERROR` as "could not complete, try again" and never as definitely "the host is busy" (the same code covers a store failure). A future additive refinement is possible only through a deliberate registry decision: a protocol-2-only error type with a closed `reason` member (so the frozen v1 `NativeErrorCode` enum is untouched), or a capability that lets a client ask whether a window is open. Neither is proposed for implementation now.
- **Cooldown: 5 seconds, initial.** After a cancel or a timeout of a selection window, the worker refuses a new selection from the same origin and tab for 5 seconds and answers from memory, without reaching the host; the host keeps no state across processes, so it cannot enforce it (a compromised worker bypasses it; the one-window-at-a-time rule and the consent per window remain the real controls). The value is a proposal to tune with usability evidence. **Accessibility and retry:** the page shows a text status (not color only) such as "Você poderá tentar de novo em 5 segundos", in a polite live region, counts down in text, then enables the action; the action is never retried automatically, is reachable and operable by keyboard, and a screen-reader user hears the same message once; a person who needs more time is not penalized, because the cooldown starts when the window closes, not when it opens.
- **Disclosure defaults.** No name, no serial, no issuer, no SAN, no fingerprint; document masked with at most three visible digits; DER and intermediates only under the separately authorized signing-selection purpose of ADR-0022.

## 2. Origin model against the real implementation
The Hub sets `claims.origin` to the installation's issuer origin and refuses an attempt recorded with another (`apps/hub/app/Domain/LocalAuthorization/IssueAuthorization.php`); `SIGNPORT_ISSUER_ORIGIN` is the App origin; the Console shares it under `/console` or has its own origin (`Surfaces::consolePrefix`); the API has its own origin or is served from the issuer origin. The host's `getTrustStatus` matches the page origin to the stored issuer by exact equality; the D3 onboarding relies on it. So **issuer == App origin == the only signing origin** holds in the supported deployments today, and the preferred MVP model (one exact App signing origin per instance, Console and API separate) is consistent with the code. Incompatible supported deployments for browser selection: Console on the App origin; an alias host name for the App; an origin different from the issuer (P3-Q12, which the Hub already refuses). The `AuthorizationVerifier` is not changed here, and the host-side check `claims.origin == issuer` for signing (plan P3 §6.1) stays a separate decision; ADR-0022 applies that equality to the new selection verifier only.

## 3. P2 regression: minimum rerun matrix for removing browser-based `listCertificates` and `readCertificate`
Historical P2 evidence stays historical: it was gathered with enumeration reachable from a browser and is not revalidated by a later change. Hardware acceptance keeps its separate test host (`org.signport.hardwareacceptance`, separately built, non-operational, not in any distribution artifact, no switch in the distribution host). No hardware campaign is run by this record.

| Area | Evidence at risk | Rerun needed after the Desktop runtime change | Kind |
|---|---|---|---|
| Distribution host, browser-launched caller | none existed (the production path never enumerated) | new tests: each protocol refuses both actions with `ORIGIN_DENIED`, omits them from `getVersion` and `getCapabilities`, and still serves them to a non-browser caller | automated, synthetic |
| `ProtocolTests`, `CertificateTests`, `NativeHostTests`, goldens `responses.jsonl` and `responses.protocol-2.jsonl` | answers to list and read | variant per caller kind; goldens regenerated and validated by `validate-golden.mjs` | automated |
| P2 D7 and D7b A1-02 (enumeration) and A1-03 (fingerprint and DER) | gathered through the hardware acceptance extension and the probe | none required for the change; if the campaign is repeated, run it through the separate test host and the probe; the earlier result is not reused for the new host | hardware, separately authorized |
| P2 D7b official-basis A1 and VALIDAR | signing path, Hub and Engine | not affected by the removal; rerun only if the signing path changes | hardware, separately authorized |
| A3 / PKCS#11 | none (allow-list empty) | none | none |
| Extension synthetic harness (D1) | `tests/browser/fixtures.mjs`, `tests/unit/host.test.mjs` use the synthetic host, not the Desktop | unchanged until the extension adopts `selectCertificate` | automated |
| D3 (PR #90) | none | none | none |
| Probe and test host (`SignPort.TestHost`, `HardwareProbe`) | use the actions as a non-browser caller | must keep working: part of the matrix above | automated |

Runtime-stage gates: the Desktop change is its own PR with its own review, mutation of the caller-kind check, and an explicit statement that no earlier physical evidence is revalidated.
