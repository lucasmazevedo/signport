# P2 D7 — Temporal semantics of the LPA and the 90-day control (F-11 follow-up)

Related: [P2-D7-lpa-republication-2026-12-17.md](P2-D7-lpa-republication-2026-12-17.md), `apps/engine/src/signport_engine/policies/icp_brasil/lpa.py` (`MAX_LPA_CYCLE`, `_dates_incoherent`), P1-E8 note §6 (B-01). **No Engine semantics changed here**: the 90-day control, `nextUpdate` expiry and the coherence rules are as they were. Section 6 is a proposal that needs explicit approval.

## 1. Sources consulted (17/12/2026)

| Source | What it says |
|---|---|
| DOC-ICP-15.03 v9.1 (still the consolidated text served at `repositorio.iti.gov.br/instrucoes-normativas/IN2021_03_DOC-ICP-15.03.htm`), Annex 3 §4.3 | "As LPAs são atualizadas pela AC Raiz pelo prazo máximo de 90 dias e contêm em seus corpos a data da sua próxima atualização." |
| same, §4.2, §4.5, §7.1, §7.2 | the LPA is signed and published by the AC Raiz; its body carries, per PA: signing period, revocation date, URL, digest, identifier; it keeps current, expired and revoked PAs |
| same, §6.1 | a PA is revoked from the issue of a new LPA whose "data de revogação" for that PA carries the **date of the LPA's issue** |
| same, §7.3 | "A LPA DEVE ser verificada em relação ao momento atual, validando-se a assinatura da LPA assim como o certificado do signatário da LPA." |
| ITI listing page (`gov.br/iti/.../lista-de-politicas-de-assinatura`) | LPA PAdES version 2.0: **cycle 01/01/2027 – 01/04/2027, VIGENTE**; the same cycle is listed for CAdES and XAdES. The page is HTML, unsigned and not byte-stable (see `sources.json`) |
| New artifacts | `.der` `nextUpdate` 2027-04-01T00:00:00Z; `.p7s` `signingTime` 2026-12-15T14:49:32Z; HTTP `Last-Modified` 2026-12-17 17:42:37 GMT (`.der`) and 18:15:21 GMT (`.p7s`) |

The text of §4.3 is the same in the version consulted for E7a; this note did not find a clarification, a technical specification or an official FAQ that defines "prazo máximo" more precisely. Absence of such text is not proof that none exists.

## 2. The instants, kept apart

| Concept | Where it comes from | Authority | Value now |
|---|---|---|---|
| Maximum republication interval | DOC-ICP-15.03 Annex 3 §4.3 | normative text | 90 days; the text does not say from which instant it is counted |
| Cycle start / end | ITI listing page | informational, unsigned HTML | 2027-01-01 – 2027-04-01 (exactly 90 days) |
| LPA issue / publication date | no field in the ASN.1 (`policyInfos` and `nextUpdate` only); §6.1 speaks of the date of issue only through revocation dates | none verifiable | not recoverable from signed data; HTTP `Last-Modified` is transport metadata, not an authority |
| CMS `signingTime` | signed attribute, declared by the signer | signed, but a declaration of the signing instant, not of publication | 2026-12-15T14:49:32Z (the previous one, 2026-09-15, preceded its cycle by 18 days) |
| `nextUpdate` | inside the signed LPA | authoritative | 2027-04-01T00:00:00Z |
| Verification-time freshness | `§7.3`: verify at the current moment | normative | the Engine requires `now <= nextUpdate` (no tolerance) |
| The Engine's future horizon | `MAX_LPA_CYCLE`, an internal bound **[D]** | implementation | `nextUpdate - now <= 90 d` |

## 3. What the Engine does, exactly

`authenticate_lpa` refuses with `LPA_EXPIRED` when `now > nextUpdate`, and with `LPA_DATES_INCOHERENT` when `nextUpdate - now > 90 days`, or when a declared `signingTime` is in the future or not before `nextUpdate`. For the published LPA the horizon rule is satisfied from **2027-01-01T00:00:00Z** (`2027-04-01 - 90 d`), not from 31/12/2026 (a figure given earlier in the republication note is corrected there). At that instant the previous LPA (`nextUpdate` 2027-01-01T00:00:00Z) is still accepted (`now > nextUpdate` is strict) and one second later it is not.

## 4. Does the implementation represent the normative requirement?

**Not exactly; it is a conservative freshness proxy, and the code already says so** (`[D]`, "not a proof of the real publication interval").

1. §4.3 constrains **the AC Raiz's update interval** (an LPA is replaced at most 90 days after the previous update). It constrains no verifier and does not define a verification-time horizon.
2. A verifier cannot check that interval from signed data: the LPA has no issue date and `signingTime` is not one (B-01: signed 108 days and now 106 days before `nextUpdate` while the cycle is 90 days).
3. The rule `nextUpdate - now <= 90 d` therefore measures how far away the end of the LPA's life is. Consequences:
   - **Fail-closed for early publication** (what happens now): a correctly published LPA is refused until its cycle begins. Nothing is lost operationally, because the previous LPA remains valid until `nextUpdate`.
   - **It does not detect an over-long cycle**: an LPA claiming a one-year `nextUpdate` would be refused for nine months and then accepted for the last 90 days. The rule limits staleness exposure, not the declared interval.
4. **Waiting does not turn a long publication interval into a compliant one.** Passing on 2027-01-01 shows only that `now` is within 90 days of `nextUpdate`. Whether the ITI complied with §4.3 is a property of the publication; the only evidence about it is the ITI page (cycle 01/01 – 01/04, 90 days), which is outside the cryptographic chain. Measured from the `.der` publication instant (17/12/2026), the interval to `nextUpdate` is 104 days; measured from the cycle start it is 90. The text does not say which is meant.

### Inconsistencies found

- I-1. The artifact's `nextUpdate` lies 104 days after its publication (106 after its signature) while §4.3 says "prazo máximo de 90 dias" — consistent only if the interval is counted from the cycle start, which the text does not state.
- I-2. The Engine's rule and the norm measure different things (horizon from `now` vs. interval between updates); the module docstring and ADR-0015 describe it as a defensive bound, but the reason code `LPA_DATES_INCOHERENT` reads as if the LPA itself were incoherent, which is not the case for early publication.
- I-3. The only authoritative-looking cycle data (the ITI page) is not machine-verifiable and is not part of what the Engine can authenticate.

## 5. Not done

No change of `MAX_LPA_CYCLE`, no date-based bypass, no freshness check disabled, no use of the production clock or edited dates in any test. The CMS compatibility change is independent of this question (see the Engine PR); with it the official LPA passes the container and the signature, and is still refused by date until its cycle begins.

## 6. Technical proposal (not implemented; needs explicit approval)

**P-1 (recommended, documentation only).** Keep the rule. Rename its description to "freshness horizon" in ADR-0015 and the docstring, state that it does not verify the republication interval, and split the reason code in reporting (`LPA_NOT_YET_IN_HORIZON` for `nextUpdate - now > 90 d` when `signingTime` is coherent) without changing any verdict. Regression: every existing date test keeps its verdict; the new code appears only in the report.

**P-2 (optional, changes semantics).** To accept an early publication on its own terms, add a maintainer-reviewed, hash-pinned `cycle` datum to the policy manifest (start and end from the ITI page, reviewed with the artifact hashes) and require `now >= start`, `nextUpdate - start <= 90 d`, `now <= nextUpdate`. Requirements: the datum can never extend `nextUpdate`, only narrow acceptance; a manifest mismatch fails closed; tests for a missing, inverted, longer-than-90-day and future-start cycle; the production clock is never overridden; independent review because it adds a trust input that is not signed by the LPA signer.

Recommendation: P-1 now; P-2 only if early adoption of a published cycle is a real requirement.
