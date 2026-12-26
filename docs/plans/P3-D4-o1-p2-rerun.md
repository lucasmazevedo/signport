<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D4 O-1: what changed in the distribution host and which P2 evidence needs a rerun

Decision O-1 (ADR-0021, accepted): the distribution host does not serve the legacy certificate inventory to a browser. This record states the change and the rerun obligations. **No physical campaign was run and no earlier evidence is revalidated by this change.**

## The change (apps/desktop)
- `Dispatcher` takes `InventoryAccess` (default `Served`, so every other composition is unchanged). The distribution host (`SignPort.NativeHost/Program.cs`) composes **no certificate catalog** and `InventoryAccess.Refused`: `listCertificates` and `readCertificate` are answered `ORIGIN_DENIED` (retryable false, text "The certificate inventory is not available to a browser.") in protocol 1 and in protocol 2, and are listed in no capability list (`getVersion` of protocol 1 and `getCapabilities` of protocol 2). A dispatcher cannot compose a catalog and the refusal at once (an `ArgumentException`).
- The value is a constant of each executable. Nothing reads it from a file, an argument or the environment, no other source file names `InventoryAccess.`, and architecture tests pin this (`InventoryCompositionTests`).
- Frozen protocol 1 files and the protocol 2 schemas are unchanged: a host that omits actions from its capability list and answers `ORIGIN_DENIED` stays within the frozen schemas (a non-empty subset of the protocol 1 actions). This is an observable behavior change, not full compatibility: a client that enumerated through the distribution host now fails with `ORIGIN_DENIED`.
- Not changed: the catalog, the certificate store, the Desktop's own use of them, the test host and probes, and the separate hardware acceptance host (`org.signport.hardwareacceptance`), which composes its own dispatcher with a catalog and is not part of any distribution artifact. No enablement flag, no fallback, no environment variable.

## Evidence that needs a rerun (only if repeated, and only through the separate test host)
| Evidence | Affected? | Rerun |
|---|---|---|
| P2 D7 / D7b A1-02 (enumeration) and A1-03 (fingerprint and DER) | gathered through the hardware acceptance extension and the probe; the earlier result stays what it was | if repeated, run through the separate hardware host or the probe; never reused for the distribution host |
| P2 D7b official-basis A1 and VALIDAR | affected only if it consumed the `certificate.json` that `readCertificate` produced in the browser | rerun through the hardware host if so |
| Windows `NativeHostTests` | the real host's capability list changes | updated here (automated) |
| Desktop protocol tests and goldens `responses.jsonl`, `responses.protocol-2.jsonl` | they use dispatchers that compose a catalog | unchanged and passing; a browser-launched-caller variant is covered by `InventoryRefusalTests` |
| A3 / PKCS#11 | none (allow-list empty) | none |
| Extension harness (D1, D3) | uses the synthetic host | none |

**Scope.** The refusal applies to the distribution host. The separate hardware acceptance host is itself started by a browser extension (the acceptance extension) and keeps enumerating; it is a test harness that is never part of a distribution artifact. Until the page-side flow exists, no browser path of a **distribution** artifact enumerates or selects certificates.

**`ORIGIN_DENIED` here and elsewhere.** Until now an `ORIGIN_DENIED` from the host meant that the caller policy refused the caller and ended the session (exit code 77). The inventory refusal is an answer of the dispatcher: the session stays open and other requests are served. A client must not read this `ORIGIN_DENIED` as "the host closed".

**What automation covers.** The source rules and Core unit tests cover the composition. `NativeHostTests` starts the real `SignPort.NativeHost` process built in CI and asserts that `listCertificates` and `readCertificate` are absent from `getVersion` and answered `ORIGIN_DENIED`; it runs on the Windows job (`SIGNPORT_ALLOW_REGISTRATION=1`, no skips there) and is skipped elsewhere. It exercises the build output, **not** a signed, installed distribution artifact: that remains unverified, and `docs/plans/P3-D4-o1-host-verification-plan.md` lists the minimum checks.
