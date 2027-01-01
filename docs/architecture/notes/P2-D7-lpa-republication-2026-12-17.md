# P2 D7 — Republication of the ICP-Brasil LPA (17/12/2026), finding F-11

Plan: [`P2-D7-hardware-acceptance.md`](P2-D7-hardware-acceptance.md) §3.6 and §6. Baseline `f2b88d9`. **Nothing in this note changes a trust anchor or a gate.** The pins of the republished pair are prepared as §10 records and take effect only when its conditions are met.

## 1. Result in one paragraph

The ITI republished `LPA_PAdES.der` and `LPA_PAdES.p7s` on 17/12/2026. The new pair is **authentic under the existing trust model** (checked outside the product with the two pinned roots, below), and the AD-RB 1.3 entry is unchanged. But the Engine **refuses it, correctly and fail-closed**, for a reason that is a change of publication format, not of policy: the new `.p7s` is an **attached** CMS (the LPA is embedded) in BER with indefinite lengths, where the Engine requires a **detached** DER signature (`LPA_SIGNATURE_MALFORMED`). Even with the container accepted, the new `nextUpdate` (01/04/2027) is more than 90 days after today, so the Engine's cycle rule would answer `LPA_DATES_INCOHERENT` until 2027-01-01T00:00:00Z. Accepting the new publication therefore needs a maintainer decision and a reviewed Engine change (§6). No fallback, converted file or relaxed check was used.

## 2. Reproduction (23:17 UTC, 17/12/2026, anonymous HTTP(S) GET, fresh empty directory)

| Artifact | URL | Last-Modified | SHA-256 now | SHA-256 before (pinned) |
|---|---|---|---|---|
| `LPA_PAdES.der` | `http://politicas.icpbrasil.gov.br/LPA_PAdES.der` | 17/12/2026 17:42:37 GMT | `ba303ed71765aca6da8742aa5e0c88fdf23d3a926faa3043f42b17647c0f0b16` | `ffb2404d4700cedd434ff663c8730c63ef0aa8c9bcea4a47fda50fbaa1583317` |
| `LPA_PAdES.p7s` | `http://politicas.icpbrasil.gov.br/LPA_PAdES.p7s` | 17/12/2026 18:15:21 GMT | `f13e81694804a25853c1583a4c7c8289d66eec94d9b0b8065ea3e610a4a01891` | `9c31f830b154fda25f336dcd52e7f1ce8bbb257d8c28f9e0ee69f3dac71d138b` |
| `PA_PAdES_AD_RB_v1_3.der` | `http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der` | 23/07/2025 12:34:47 GMT | `23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd` (unchanged) | same |
| AC Raiz v5 / v12 | `https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv5.crt` / `…v12.crt` | not recorded | `5bd85f21…` / `ce6c66c7…` (unchanged) | same |

- The ITI publishes the hashes of the new pair (`LPA_PAdES_der-sha256.txt`, `LPA_PAdES_p7s-sha256.txt`); both equal the downloaded bytes.
- The previous bytes are no longer served, so the **previous** content cannot be re-fetched; the "before" column and the facts below come from the repository record (`sources.json`, P1-E8 note §6, D7 note §6).

## 3. What changed and what did not

| Aspect | Previous (repository record) | Current |
|---|---|---|
| `nextUpdate` | 01/01/2027 00:00:00Z | **01/04/2027 00:00:00Z** |
| CMS `signingTime` | 15/09/2026 14:50:50Z | **15/12/2026 14:49:32Z** |
| `.p7s` form | detached CMS, DER (Engine requirement) | **attached** CMS (`eContent` = the 2949-byte LPA), BER indefinite length |
| Signer certificate | an ITI certificate issued by AC Presidência da República v5 | an ITI certificate issued by the same CA, `notBefore` 26/06/2026, `notAfter` 02/03/2029, SHA-256 `6f32f3be…` (the previous fingerprint was not recorded) |
| Policy entries | 18 | 18 |
| AD-RB 1.3 (`2.16.76.1.7.1.11.1.3`) | valid, period 23/07/2025 – 22/10/2037, file digest `23da544a…` | **same** |
| AD-RB 1.2 | revoked 23/07/2025 | same |

All 18 entries parse with the Engine's strict LPA parser; the other 17 entries were not compared with the lost previous file entry by entry, only the AD-RB 1.3 entry (against `sources.json`) and the entry count.

## 4. Authenticity check (outside the product; it establishes nothing inside it)

Run with OpenSSL 4.0.3 and the Engine's own identity function, on the scratch copy only:

1. The embedded content of the new `.p7s` is byte-identical to the downloaded `LPA_PAdES.der` (same SHA-256), and the CMS signature verifies.
2. **Anchor:** only the pinned AC Raiz v5 (`5bd85f21…`, obtained over HTTPS with the system store). The AC Presidência da República v5 certificate (from the `acprv5.p7b` the procedure already uses, not from the new artifacts) is an *untrusted* intermediate; the signer certificate embedded in the new `.p7s` was **not** used as trust, only as the object under test.
3. `openssl verify -crl_check_all` with the CRLs of AC PR v5 (`nextUpdate` 18/12/2026 04:54:45Z) and of AC Raiz v5 (`nextUpdate` 16/03/2027): the signer certificate chains to the pinned root, not revoked.
4. `_check_identity_and_role` of the Engine, with the pinned ITI CNPJ: identity, legal-person role, non-CA, key usage and EKU rules **pass**.
5. The AD-RB 1.3 LPA entry equals the digest of the unchanged `PA_PAdES_AD_RB_v1_3.der`.

Limit of this evidence: it is one reading by the orchestrator on one host, over plain HTTP for the LPA pair, with integrity coming from the CMS signature and the chain, as before. It is not the Engine's verdict. The Engine's verdict on the new pair is `LPA_SIGNATURE_MALFORMED` (provision aborted, nothing written into a basis).

## 5. Trust policy or semantics

- **Trust anchors, signer identity rules, algorithms, AD-RB 1.3 period and digest: no change observed.**
- **Container:** attached BER instead of detached DER. The signed attributes (content type, signing time, message digest) are those the Engine already checks. Attached content is not a new trust input *if* the Engine verifies that the embedded bytes equal the separately downloaded LPA; the Engine does not have that code path.
- **Cycle:** the LPA now declares a next update 105 days ahead on 17/12/2026 (104 from the `.der` publication instant). DOC-ICP-15.03 Annex 3 §4.3 says "no máximo 90 dias", and the publication seems to be made ahead of its cycle, as in B-01 of P1-E8 §6 (the ITI listing page for the new cycle was not consulted). The Engine's rule `nextUpdate − now ≤ 90 d` is the interpretation recorded as decision A of B-01; it is not touched here. From 2027-01-01T00:00:00Z the rule passes for this `nextUpdate` (`nextUpdate - 90 d`); that shows only that the verification instant is within the horizon, not that the publication interval complies (see [P2-D7-lpa-temporal-semantics.md](P2-D7-lpa-temporal-semantics.md)).
- The previous LPA expires on 01/01/2027, so a decision before that date is only needed if the official campaign must run on a basis with the previous or the new file.

## 6. Decisions required from the maintainer

1. **Container.** Choose one:
   - **(a)** wait for the ITI to republish a detached DER `.p7s` (no code change; official-basis signing stays blocked until then); or
   - **(b)** approve an Engine change that accepts an attached CMS in BER for the LPA signature, *only* if the embedded content equals the pinned-by-hash LPA bytes, with the rest unchanged (anchors, identity, role, revocation, freshness), negative tests (mismatch, extra signers, wrong content type, truncated BER) and an independent security review before merge. This is a trust-boundary change.
2. **Identity.** After (a) or (b), approve the new LPA identity (`ba303ed7…` and the corresponding `.p7s` hash) as the pinned basis, with the exact `nextUpdate` (01/04/2027) and the `sources.json` and D7 §3.6 updates, once the maintainer has reviewed §4.
3. **Cycle rule.** Confirm that the 90-day rule stays as is (the official campaign then runs on or after 2027-01-01T00:00:00Z) or decide otherwise; the orchestrator does not recommend loosening it.

Until then: pins unchanged, the Engine unchanged, the §3.6 hashes are **not reproducible** (the old bytes are gone), official-basis signing and VALIDAR remain pending.

## 7. Not done

No Engine, fixture, hash-pin or trust-bundle change; no fallback to an unverified policy file; no conversion of the new `.p7s` into a detached form; no freshness or expiry check disabled.

## 8. Follow-up (18/12/2026)

- The Engine candidate for decision 1(b) is a separate PR (`apps/engine/.../lpa_cms.py`); it is **not merged** and activates no LPA identity. With it, the new pair passes the container and the CMS signature in a local check and is still refused by `LPA_DATES_INCOHERENT` until 2027-01-01T00:00:00Z. Temporal analysis: [P2-D7-lpa-temporal-semantics.md](P2-D7-lpa-temporal-semantics.md).
- CI of PR #82: `desktop (ubuntu-24.04)` failed once in `ConsumeTests.No_server_behaviour_causes_a_second_request("close before body")` (`hub.Requests` empty) and passed on rerun. The cause was not investigated, so the failure is **intermittent and unexplained**; it is not established that it predates the change (the change touched no test or product code). The test is the coverage cited for F-10, so it deserves its own diagnosis.
- Local check on the candidate (17/12/2026 23:42 UTC, freshly downloaded official artifacts, pinned roots, no clock override): `provision` fails with `PolicyStateError: LPA_DATES_INCOHERENT`. The container, the embedded-content binding, the CMS signature, the signer identity and role passed (they run first); the path and revocation checks run after the date rule, so this run is **not** the Engine's verdict on them (the independent OpenSSL check of §4 is). Nothing was edited or re-dated to obtain a different result.

## 9. Pending normative identity (recorded 18/12/2026; nothing activated)

Candidates, as publicly observed on 17/12/2026 and reported by the maintainer; **no pin in `sources.json`, no D7 §3.6 hash, no trust bundle and no manifest was changed**.

| Item | Value |
|---|---|
| `LPA_PAdES.der` | SHA-256 `ba303ed71765aca6da8742aa5e0c88fdf23d3a926faa3043f42b17647c0f0b16` (matches the ITI-published `LPA_PAdES_der-sha256.txt`) |
| `LPA_PAdES.p7s` | SHA-256 `f13e81694804a25853c1583a4c7c8289d66eec94d9b0b8065ea3e610a4a01891` (matches `LPA_PAdES_p7s-sha256.txt`) |
| Published / signed | `.der` Last-Modified 2026-12-17 17:42:37 GMT, `.p7s` 18:15:21 GMT; CMS `signingTime` 2026-12-15T14:49:32Z |
| Declared cycle | ITI page: 2027-01-01 to 2027-04-01, VIGENTE; `nextUpdate` 2027-04-01T00:00:00Z |
| Unchanged | `PA_PAdES_AD_RB_v1_3.der` `23da544a…`, AC Raiz v5 `5bd85f21…`, v12 `ce6c66c7…` |

**What the earlier OpenSSL verification is and is not.** It was an independent reading (embedded content equals the `.der`, CMS signature, chain to the pinned v5 root with the AC PR v5 intermediate, CRLs not revoking the signer, signer identity by the Engine's own function). It is **not** an Engine verdict: the Engine's run on these artifacts ended at `LPA_DATES_INCOHERENT`, before its path and revocation steps. The earlier text calling the pair "authentic" is to be read with that limit.

**Limits that remain:** the temporal interpretation of §4.3 is unresolved (the cycle comes from an unsigned HTML page), the previous bytes are no longer served, and the plain-HTTP transport proves nothing by itself.

**Before any activation, repeat from scratch** on the day: artifact identity (published hashes, fresh download, pinned roots over HTTPS), the Engine's own verdict (signature, signer identity and role, pinned path, revocation from fresh CRLs, `nextUpdate` and the freshness horizon) without any change to the clock or the dates, the applicable policy entry (AD-RB 1.3 file digest and period), and a maintainer review of that evidence. Only then may pins, §3.6 and the Windows prompt be updated, in a separate PR.

## 10. Pins prepared (27/12/2026; not activated)

The pins of `docs/references/icp-brasil/sources.json` and of the hardware note §3.6 are prepared in a draft pull request, ahead of the order of §9, by maintainer decision. Observed on 27/12/2026: both hashes equal the ITI's published ones; the attached content equals the `.der`; the signature verifies to the pinned root with revocation checked; `provision` at the real time refuses the pair with `LPA_DATES_INCOHERENT` only as its reported failure.

It is merged only from 2027-01-01T00:00:00Z, after a fresh download still matches, `provision` with fresh CRLs and no clock change reports `lpa_accepted` true and `lpa_next_update` 2027-04-01T00:00:00+00:00, the maintainer reviews that evidence and it is recorded here.

## 11. The signature file was republished again (28/12/2026)

`LPA_PAdES.der` is unchanged (`ba303ed7…`, same `nextUpdate`). `LPA_PAdES.p7s` was replaced (`Last-Modified` 28/12/2026 17:12:57 GMT): SHA-256 `7214b4313fc65749c70fc06b5f66958cc00c6469b9a824d44f19c9074f1dd17f`, equal to the ITI's published hash, `signingTime` 2026-12-28T16:30:21Z, same signer certificate (`6f32f3be…`). It is **detached** again, with BER indefinite lengths on the wrappers and definite lengths on everything the signature covers. The pin of §10 (`f13e8169…`) no longer matches what the ITI serves, so the pins of this pull request now name the new file.

Observed on 28/12/2026: OpenSSL verifies the signature over the `.der` and the chain to the pinned root with current CRLs; the Engine accepts the CMS, both before and after the ADR-0015 amendment of the same day, refuses it over an altered LPA (`LPA_CONTENT_MISMATCH`) and with a trailing byte (`LPA_SIGNATURE_MALFORMED`), and `provision` at the real time fails only with `LPA_DATES_INCOHERENT`. That is not an acceptance. The conditions of §10 stay as they are, and a further republication stops the merge again.

## 12. Repeated from scratch inside the window (01/01/2027, about 20:15 America/Fortaleza)

Run on the tree that joins this pull request with `main`, with the real clock (compared with three HTTPS servers) and no check relaxed:

| Check | Result |
|---|---|
| Fresh download | the ITI serves the same files: `LPA_PAdES.der` of 17/12/2026, `LPA_PAdES.p7s` of 28/12/2026, `PA_PAdES_AD_RB_v1_3.der` of 23/07/2025. All equal the pins, and the LPA pair equals the ITI's published hashes |
| OpenSSL, outside the product | signature over the `.der`; signer chained to the pinned AC Raiz v5; not revoked, with the lists of that moment |
| Applicable policy | AD-RB 1.3, signing period 23/07/2025 to 22/10/2037, not revoked, file digest equal |
| Engine, `provision` | `lpa_accepted` true, `lpa_next_update` 2027-04-01T00:00:00+00:00 |

**Found on the way:** the pilot's `pilot_official.py` gave the Engine neither the intermediate authority of the LPA's signer nor the revocation lists, and the Engine refused with `LPA_SIGNER_CHAIN_INDETERMINATE`. Until this day the date refusal came first and hid it. The Engine was right: ADR-0015 forbids an implicit download, and the operator provisions that evidence. The script now downloads AC Presidência da República v5 and the two lists from the addresses that the certificates name. They are verified by the Engine up to the pinned root, never trusted. The list of AC Presidência da República v5 lasts about six hours, and the Engine authenticates the LPA again when it completes and validates a signature, so the script refuses to start with less than two hours left. Two tests that altered the month of a `signingTime` also failed by date alone; they now alter the seconds.

Several normative texts that `sources.json` cites for reference (DOC-ICP-15.03 among them) no longer match the recorded hashes: the ITI rewrote these HTML files on 08 and 09/12/2026. They are not inputs of the Engine; the comparison of their text is pending.
