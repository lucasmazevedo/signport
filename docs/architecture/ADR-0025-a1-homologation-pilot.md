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

`tools/pilot/pilot.ps1` composes the synthetic pilot: the Engine launcher (mounting only the `binding` directory), its own Docker project and volumes, loopback ports, a throwaway TLS authority, the approval of the appended revision, the protected copy of the signed PDF and a cleanup that removes and then looks for each item. It has run on the maintainer's Windows 11 with synthetic certificates and once with a real one (see the evidence). While the lock below is empty it takes no real certificate: **blocking for one** are an LPA in force for the official basis (`-Basis official` provisions it), the lock below, the synthetic journey on Windows and the maintainer's separate authorization.

A certificate already in Windows is used by `start -Basis official`. The host and the script refuse any without the synthetic marker while `PilotGate.AuthorizedCommitment` is empty. Such a session lasts one hour at most: revocation is checked when it opens and again on the signed file, and a revocation in between is a residual risk that uses the key but publishes nothing. The cleanup removes only what the pilot created, including the compiled host, and checks that every certificate with a key found before it is still there with the same key reference (container and provider; the key itself is not opened).

### Authorization of the one real certificate (amendment, 28/12/2026)

The first design would have published a hash derived from the certificate's fingerprint. Whoever has the certificate, and a signed PDF is enough, could confirm that the hash is of that person, for as long as the repository exists. The maintainer decided that nothing linkable to the certificate is published.

- **Public half**, two lines of `PilotRestrictions.cs` in a reviewed commit: when the authorization ends, and HMAC-SHA-256 (RFC 2104, FIPS 198-1), under a random 256-bit secret, of a fixed text with the SHA-256 of the certificate, the machine and that end. Without the secret the HMAC identifies nobody, even to who has the certificate.
- **Private half**, the secret: made by `pilot.ps1 authorize` in the pilot host, kept under DPAPI for the maintainer's Windows user, outside every folder that a container mounts. No command prints it, takes it as an argument or logs it.
- **Authorizing is not using.** `authorize` opens no key and starts nothing; its output opens nothing until it is in `main`. `start` refuses a commit that is not in `main`, or whose pilot is not the one `main` has now, so closing the lock in `main` closes it on the machine. The host has no command that changes the lock.
- **One certificate, by construction.** The secret and the certificate are the only inputs on the machine, and the expected HMAC is compiled from the commit. Putting another certificate in its place needs a secret under which the HMAC of the other text is the same: a second preimage of HMAC-SHA-256. A secret that is missing, cut, altered or made for another certificate refuses, and the tests show it with the real host on Windows.
- **Limits asked at every use, in the host:** the end, at most 72 hours ahead; the machine; a session of one hour at most that does not outlive the authorization; and one signature released by the host. The use is recorded on disk before the pipeline runs, so a crash leaves it used. It is given back only when the person declined, or when the consumption of the Hub's authorization was not confirmed in time: no signature left the host. After a late refusal the key may already have been used for a signature that was discarded; in either case the Hub may have consumed its authorization, which then needs a new request.
- **The consent window of the product stays**, and so do `USAR` and `APROVAR`.
- **End.** `conclude`, a command of its own after `stop`, removes the secret once the evidence is collected and checked (maintainer decision).

**Audit limitation, accepted.** After `conclude` nobody can show, from the repository, which certificate was authorized; what remains is that some certificate was, when, in which commit, and the signed PDF and the answer of VALIDAR that the maintainer keeps. The independent review covers the code and the commit; that the HMAC is of the intended certificate is checked by the maintainer alone, who sees issuer and validity when authorizing.

**What this does not stop.** DPAPI keeps the secret from other users of the computer and from who takes the disk, not from another program that runs as the same user: any of them can ask Windows to open it. Who controls the Windows account can also compile another program, delete the mark of use, or change what `git` answers; no lock in code prevents that. It prevents error and silent substitution, and leaves the integrated commit as a trace. Deleting a file does not guarantee that a solid-state disk or a backup forgot it; what may remain is under DPAPI. If the secret ever leaks, the public half becomes confirmable by who has the certificate.

This belongs to the pilot. It is no model for the authorization of the product, which stays as it is.

Before a real certificate: the refusal and artifact tests; the whole journey on Windows with a synthetic certificate; an independent security review with no open critical, high or medium finding; Quick and Targeted CI green; the certificate's eligibility, algorithm and chain checked without using the key; and the maintainer's authorization.

## Alternatives

Dropping the marker in the acceptance host would weaken D5-LAB. Opening the product gate is D5-OPERACIONAL without its prerequisites. The synthetic basis with a real certificate could publish only by loosening validation. A remote HTTPS staging pilot is not covered and needs an amendment.

## Security and licensing impact

A composition now exists that signs with a real certificate under another gate. Whoever controls the Windows account and the local Hub could request a signature, which still needs the person's approval in the window. Personal data stays in local volumes until cleanup. No new dependency.

## Consequences

It allows a first signature with a real certificate through the product's interface, in homologation. It changes no acceptance count and replaces neither D5-OPERACIONAL nor its prerequisites.

## Validation evidence

Portable tests of the restrictions and of the composition (`PilotHostTests`), which read two real preparations of the synthetic test document (`pilot-binding.json`), the Engine export test (`test_pilot_evidence.py`), the environment tests with a synthetic stand-in of the official basis: chain, altered basis, missing and online revocation (`test_pilot_environment.py`) and the extension switch test (`pilot-host.test.mjs`). On Windows, in CI: the certificate handling, the provider of each kind of key, the DPAPI half (`PilotAuthorizationTests`), the whole authorization and the refusals of the session with the real host (`test-authorization.ps1`), and what a pilot killed at known moments leaves and how it is recovered (`test-interrupted.ps1`). A kill between the consent window and the signature is covered only by the portable tests of the mark of use.

**First signature with a real certificate (01/01/2027, 22:34 America/Fortaleza).** The maintainer, on Windows 11, at commit `dd6ca95b`, under one authorization for one signature: the synthetic test document, signed with an ICP-Brasil A1 certificate already installed in Windows, on the official basis (LPA in force since that day). The Engine validated the file before it was preserved, and the ITI's VALIDAR reported "Assinatura aprovada" at 22:37. The ITI's report and the file stay with the maintainer, because they carry the holder's data. The lock is empty again. This is homologation evidence for one certificate, one provider and one document: it is not a conformity claim, and D5-OPERACIONAL stays blocked.
