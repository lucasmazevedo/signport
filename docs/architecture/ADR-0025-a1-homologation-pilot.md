<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0025 — Homologation pilot with one real A1 certificate

Status: Accepted for implementation and testing with synthetic material (27/12/2026, maintainer decision). Using a real certificate needs a separate authorization, given at the time of execution.

## Context

D5-LAB proves the complete journey with a synthetic certificate. The product host does not sign (`StageGates.OperationalSigning = false`), the synthetic acceptance host shows only certificates marked `OU=SIGNPORT-SYNTHETIC`, and the hardware harness signs with a real A1 without the Hub or the product's windows. The laboratory Engine trusts only its own synthetic PKI and the Hub publishes only a `valid` result, so a real certificate there would end without a signed PDF: the pilot needs the official normative basis, and therefore an LPA the Engine accepts.

## Decision

A **pilot**: a separate test composition for one person, one machine and a short time. It is not D5-OPERACIONAL and not an operational risk acceptance.

1. **Separation from the product.** `apps/desktop/tests/SignPort.PilotHost`, host name `org.signport.pilot`, its own data directory. It composes the real parts and only refuses more. The product host, the acceptance host, the stage gates and the empty PKCS#11 allow-list are unchanged; only the Windows certificate store is used. The Hub runs in development mode; production mode still refuses. Pilot volumes, keys and normative basis are separate from the laboratory's.
2. **`https://localhost` only**, checked by the trust command and at every use; a throwaway TLS authority trusted for the current user with the person's confirmation; ports on 127.0.0.1; no new listener.
3. **One machine, one installation, one certificate**, by SHA-256 fingerprint. The synthetic marker is not required in this host only.
4. **Session** of two hours by default and four at most; the host itself refuses a longer one, a clock turned back while it runs (a new process trusts the computer's clock), and an authorization that would outlive the session.
5. **One authorized test document**, by SHA-256, and **one approved appended revision**. Before the consent window the host requires proof, from the prepared PDF and the signed attributes exported by the pilot's Engine launcher, that:
   - the signed attributes hash to the authorized digest and are the four the Engine writes: data content, the message digest, one signature policy with one qualifier (the policy address) and the signing certificate. The official AD-RB 1.3 policy must carry the hash pinned in the repository; the synthetic policy of the laboratory is approved only for a certificate marked synthetic. The policy and certificate attributes, whole, have the SHA-256 the maintainer approved;
   - their `messageDigest` covers the whole prepared PDF but an empty signature;
   - the prepared PDF begins with exactly the authorized document;
   - the revision appended to it has the SHA-256 the maintainer approved after reading it (`SignPort.PilotHost.exe increment`, which also checks the certificate's issuer and serial number). It may hold no stream, no escaped name and only the names of an invisible signature field. Only the values of one preparation are left out of that hash, each present exactly once: ByteRange, dates (within ten minutes of now), file identifiers, field name (`SignPort-<32 hex>`) and cross-reference offsets, each offset checked against what it points at.

   The files are not trusted; only the hashes decide. A different pyHanko version or document needs a new approval, and a document whose page resources use other names is refused. No contract changes.
6. **Key and consent.** The private key stays in the Windows store; no PFX, password or PEM. The product's consent window, unchanged: one approval, one signature. The authorization is the Hub's JWS, verified against the pinned key and consumed once before the key is opened.
7. **Hub signing key on disk**, without KMS or HSM, only during the local pilot, readable by the pilot's user only, and removed and checked at cleanup. This extends the custody waiver of ADR-0024, which covered only the synthetic laboratory, to this pilot.
8. **Holder policy (H-1) not enforced**, for this personal and controlled homologation only; never for production or third parties.
9. **Official basis** for the Engine: pinned ICP-Brasil roots, pinned LPA and policy, online revocation, AD-RB PAdES 1.3, no timestamp. Only `valid` publishes.
10. **Not distributed.** Code only under `tests/` and `tools/`; nothing under `src/` names it; only a development server of the extension may name its host.
11. **Evidence and cleanup.** Audit records without identity. A protected local copy of the signed PDF is kept for validation by the maintainer; the registration, trust authority, volumes, keys, basis, binding evidence and browser profile are removed.

`tools/pilot/pilot.ps1` composes the synthetic pilot: the Engine launcher (mounting only the `binding` directory), its own Docker project and volumes, loopback ports, a throwaway TLS authority, the approval of the appended revision, the protected copy of the signed PDF and a cleanup that removes and then looks for each item. It has not run on Windows. It takes no real certificate: **blocking for one** are an LPA in force for the official basis (`-Basis official` provisions it), the lock below, the synthetic journey on Windows and the maintainer's separate authorization.

A certificate already in Windows is used by `start -Basis official`. The host and the script refuse any without the synthetic marker while `PilotGate.AuthorizedRealCertificate` is empty. Opening it names one certificate, by a code derived from its fingerprint, in a reviewed commit made with the authorization for that use and reverted after it; every other real certificate stays refused, and the tests hold in both states. Such a session lasts one hour at most: revocation is checked when it opens and again on the signed file, and a revocation in between is a residual risk that uses the key but publishes nothing. The cleanup removes only what the pilot created, including the compiled host, and checks that every certificate with a key found before it is still there with the same key reference (container and provider; the key itself is not opened).

Before a real certificate: the refusal and artifact tests; the whole journey on Windows with a synthetic certificate; an independent security review with no open critical, high or medium finding; Quick and Targeted CI green; the certificate's eligibility, algorithm and chain checked without using the key; and the maintainer's authorization.

## Alternatives

Dropping the marker in the acceptance host would weaken D5-LAB. Opening the product gate is D5-OPERACIONAL without its prerequisites. The synthetic basis with a real certificate could publish only by loosening validation. A remote HTTPS staging pilot is not covered and needs an amendment.

## Security and licensing impact

A composition now exists that signs with a real certificate under another gate. Whoever controls the Windows account and the local Hub could request a signature, which still needs the person's approval in the window. Personal data stays in local volumes until cleanup. No new dependency.

## Consequences

It allows a first signature with a real certificate through the product's interface, in homologation. It changes no acceptance count and replaces neither D5-OPERACIONAL nor its prerequisites.

## Validation evidence

Portable tests of the restrictions and of the composition (`PilotHostTests`), which read two real preparations of the synthetic test document (`pilot-binding.json`), the Engine export test (`test_pilot_evidence.py`), the environment tests with a synthetic stand-in of the official basis: chain, altered basis, missing and online revocation (`test_pilot_environment.py`) and the extension switch test (`pilot-host.test.mjs`). Nothing has run on Windows yet.
