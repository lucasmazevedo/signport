<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D4: the selection service wired to the Desktop dispatcher

Status: draft PR, not for merge in the authorizing round (maintainer decision, PROMPT 38.10.3 §4). Contracts: ADR-0021, ADR-0022 (accepted), `docs/plans/P3-D4-signing-selection-contracts.md`. The service, gate, window and verifier are the existing ones; nothing was duplicated.

## What is wired
- `Dispatcher` takes an optional `SelectionService`. `selectCertificate` is served **in protocol 2 only**, and only when the service is composed **together with the trust actions** (one store, one protocol 2). `getCapabilities` (protocol 2) lists it exactly then; protocol 1 (`getVersion`, `getCapabilities`) is byte-identical with or without the service.
- A host without the service answers the action `DRIVER_UNAVAILABLE` (golden `selectCertificateUnavailable`), which an older or reduced host also does. Protocol 1 refuses the action in validation (`INVALID_MESSAGE`). There is no fallback to `listCertificates` or `readCertificate`: the selection branch of the dispatcher cannot name the catalog, the signer or the chain (architecture test).
- Purpose comes from the closed request shape the validator already accepts (an authorization is present exactly for `select-signing-certificate`). The result is the service's closed object copied member by member. Failure codes pass through unchanged (D-2); a declined selection says "The selection was not approved."
- `Program.cs` builds the service from `CatalogSelectionProvider` (public data only), `WpfSelectionPrompt` and the session signing turn, and only when the trust actions exist.
- `signHash`, `OperationalSigning` and the PKCS#11 allow-list are untouched.

## RSA-PSS and other self-named roots (incompatibility found and closed safely)
ADR-0022 point 13 releases "no root". The previous determination kept a certificate whose names are equal but whose signature algorithm the host does not verify (RSA-PSS), because omission was reserved for proven roots. A provider chain containing a self-signed RSA-PSS root would therefore release a root, contradicting the contract. Now such a certificate is `RootKind.Undetermined`: it is never released as an intermediate and the leaf's chain is marked not determinate, so the leaf is **not offered for a signing selection** (identification discloses no chain and is unaffected). Cross-certificates and rollovers (different names, or equal names whose signature fails under their own key) are still kept. A compatible solution (verifying RSA-PSS with the platform and its parameters) needs its own reviewed change; until then the safe refusal applies. A platform that cannot verify a key type is treated the same way.

## Evidence and what is not claimed
Core tests of the dispatcher with a synthetic provider and a scripted window (`SelectionDispatcherTests`, no machine certificate enumerated, no key opened, no PIN, a signer that fails the test if called); a compiled-host test on the Windows job (registration build output, empty trust store: capability listed, request refused before any window). Mutants for the composition and the root determination are in `eng/mutate.py`. Not claimed: physical Windows 11 behavior of the window with a real browser, a real provider, a signed installed binary, the extension (stage 4) or the Hub (stage 5).

## Interaction with #105 (O-1)
`Program.cs` there removes the catalog from the distribution host. This change leaves the catalog composition as it is; the two touch neighboring lines of the composition root and will need a sync merge. The selection provider reads the store directly and does not depend on the browser-facing catalog.
