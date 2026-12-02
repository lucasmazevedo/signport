# P1/E7a — ICP-Brasil normative foundation

Date: 02/12/2026. Branch `feat/engine-icp-brasil`, from `main` at `3b72bcb` (E6 merged). Scope: documentation and disposable spikes only. No production code, P0 contract, OpenAPI, schema, `uv.lock` or `pyproject.toml` changed. No real certificate, real PDF, personal data, VALIDAR upload or Bird ID was used.

This note records **what the official sources say** and **what the spikes proved**. The implementation plan and the decisions that need approval are in `docs/plans/P1-E7-E8-icp-brasil-policy-interoperability.md`. The machine-readable list of sources with hashes is `docs/references/icp-brasil/sources.json`.

Labels used below:
- **[N] normative:** stated in an official ICP-Brasil document or artifact, cited by version and item.
- **[V] verified:** reproduced in E7a against the official artifact or the pinned libraries.
- **[I] interpretation:** a technical reading where the text is not explicit; needs approval or E8 evidence.

## 1. Sources and versions

All retrieved on 02/12/2026 by anonymous GET. Full URLs and SHA-256 in `sources.json`. No third-party file was added to the repository; redistribution rights for ICP-Brasil artifacts remain unverified (SPEC §23, L08).

| Document | Title | Version consulted | Published | In force | Use in SignPort |
|---|---|---|---|---|---|
| DOC-ICP-15.03 | Requisitos das Políticas de Assinatura Digital | 9.1 (consolidated by IN 03/2021, amended by IN 33/2025 and IN 34/2025) | 17/07/2025 | since 17/07/2025 | Policy formats, PAdES tables, AD-RB PAdES policy text (Annex 2, Title 11) |
| IN ITI 33/2025 | Inclui novas versões das PAs | — | 12/06/2025 | — | Introduced PAdES AD-RB 1.2 |
| IN ITI 34/2025 | Inclui novas versões das PAs PAdES | — | 17/07/2025 | — | Introduced PAdES AD-RB 1.3; approved DOC-ICP-15.03 v9.1 |
| DOC-ICP-15.01 | Requisitos para Geração e Verificação | 4.0 (IN 01/2021) | 12/02/2021 | since 01/03/2021 | Generation and verification rules, result states |
| DOC-ICP-15.02 | Perfil de Uso Geral | 4.0 (IN 02/2021) | 12/02/2021 | since 01/03/2021 | PAdES attribute and dictionary profile |
| DOC-ICP-15 | Visão Geral | **4.0** (Res. CG ICP-Brasil nº 182) | 18/02/2021 | since 2021 | Definitions (time references, item 6.12). Replaces v3.0 (2015), which E7a had cited by mistake (Q-09) |
| DOC-ICP-01.01 | Padrões e Algoritmos Criptográficos | **6.0** (IN 22/2022 consolidated + IN 35/2026) | 30/01/2026 | — | Algorithms (mandatory reference of DOC-ICP-15.01 2.2.3.1 f and 2.5.1) |
| DOC-ICP-12 | Requisitos das DPs das ACTs | 2.1 (Res. 172/2020, compiled) | — | — | Time-stamping only; out of E7 |
| Nota Técnica ITI 16/2025 | Revocation of the 2025 PAdES policies (SEI 0746523) | — | 17/07/2025 | — | Q-01 |
| DOC-ICP-04 | Requisitos Mínimos para as PCs | 8.3 (Res. 179/2020 consolidated, up to Res. 212/2025) | 30/01/2025 | — | Certificate profile, otherName layouts, KU/EKU |
| DOC-ICP-04.01 | Atribuição de OID | IN 15/2020 + IN 28/2024 | 18/11/2020, 26/11/2024 | — | OID arcs |
| LPA_PAdES | Lista de Políticas de Assinatura PAdES | cycle 03/10/2026 to 01/01/2027 | — | `nextUpdate` 2027-01-01 | Authoritative list of PAdES policies |
| PA_PAdES_AD_RB v1.0, v1.1, v1.2, v1.3 | AD-RB PAdES policy artifacts (DER) | — | 2015, 2018, 2025, 2025 | see §2 | Policy rules in machine form |
| AC Raiz v5, v12 | ICP-Brasil root certificates | — | 2016, 2024 | until 2029, 2037 | Trust anchors named by the policies |
| VALIDAR guide | Guia do Desenvolvedor | as retrieved | — | — | E8 planning |

Every policy and LPA file matched the SHA-256 that the ITI publishes next to it (`*-sha256.txt`) [V]. The LPA's detached CMS signature (`LPA_PAdES.p7s`) verifies mathematically over `LPA_PAdES.der`. It was signed by an ITI certificate under "AC Presidência da República v5" on 15/09/2026. Its chain was not validated in E7a [V].

**Inaccessible or not analysed:**
- `LPA_PAdES.xml` returned HTTP 404. The DER LPA is the machine form used.
- DOC-ICP-12.01 (time-stamp licence profile) was not analysed: only needed with time-stamps.

**Analysed in the review of 02/12/2026 (§11):** DOC-ICP-15 v4.0, DOC-ICP-01.01 v6.0, DOC-ICP-12 v2.1, Nota Técnica 16/2025, the official LPA ASN.1 module `LPAv2.asn`, RFC 3125, RFC 3370, RFC 4055, RFC 5035, RFC 5652, RFC 5754, RFC 8017, ETSI TR 102 272, ETSI TS 102 778-3 and ETSI TS 101 733. All were accessible.

**Earlier statements found to be stale:**
- `docs/plans/P1-engine-cryptographic-core.md` §E7 says to use the `ETSI.CAdES.detached` subfilter. This contradicts the policy (§4).
- The ITI "documentos principais" page still lists DOC-ICP-15.03 v7.4 (2018) as the latest PDF. The consolidated v9.1 exists only on `repositorio.iti.gov.br`.
- SPEC §27 correctly anticipates "IN 34/2025, novas versões PAdES".

## 2. PAdES AD-RB policies

Source: LPA_PAdES (cycle ending 01/01/2027), the four PA artifacts, and DOC-ICP-15.03 v9.1 Annex 2 Title 11 [N][V].

| Version | OID | Signing period | LPA status | Internal policy hash (SHA-256) | Anchors | Signature algorithms |
|---|---|---|---|---|---|---|
| 1.0 | 2.16.76.1.7.1.11.1 | 25/08/2015 – 02/03/2029 | valid | `501d69b4…11b9e58` | AC Raiz v2, v5 | sha256/sha512 WithRSA, ≥ 2048 bits; acceptable certificate policies A1–A4 (2.16.76.1.2.{1..4}.{1..100}) |
| 1.1 | 2.16.76.1.7.1.11.1.1 | 14/05/2018 – 02/03/2029 | valid | `44fc5816…e9bb63f8` | AC Raiz v2, v5 | sha256/sha512 WithRSA, ≥ 2048 bits; acceptable certificate-policy set **empty** |
| 1.2 | 2.16.76.1.7.1.11.1.2 | 12/06/2025 – 22/10/2037 | **revoked 23/07/2025** | `bf22358c…c082ee2` | AC Raiz v5, v12 | as 1.3 |
| 1.3 | 2.16.76.1.7.1.11.1.3 | 23/07/2025 – 22/10/2037 | valid | `23e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60` | AC Raiz v5, v12 | sha256/sha512 WithRSA (≥ 2048), sha256/sha512 WithECDSA (≥ 256), Ed25519/Ed25519ph (256), Ed448/Ed448ph (456) |

Full hashes are in `sources.json`.

Common rules for all four versions (Title 11 and the artifacts) [N][V]:
- **Name:** "POLITICA ICP-BRASIL PARA ASSINATURA DIGITAL COM REFERENCIA BASICA NO FORMATO PDF, versão x.y".
- **Issuer:** "C=BR, O=ICP-Brasil, OU=Instituto Nacional de Tecnologia da Informacao - ITI".
- **Scope:** PDF only, and multiple signatures are allowed (item 4).
- **No time-stamps.** Later validation needs temporal references agreed by law or contract (item 4, v1.0/1.1 text). The 1.2/1.3 text states only validation within the certificates' validity.
- **Content:** detached (5.2.1.1.1).
- **Mandatory signed attributes:** `id-contentType`, `id-messageDigest`, `id-aa-signingCertificateV2` and `id-aa-ets-sigPolicyId` (5.2.1.1.2). There are no mandatory unsigned attributes (5.2.1.1.3).
- **`signingCertificateV2`:** references only the signer certificate. In the artifact, `mandatedCertificateRef = signerOnly` (5.2.1.1.4).
- **Certificates in the signature:** the signer certificate (5.2.1.1.5).
- **Extension `br_ext_mandatedPdfSigDicEntries`** (OID 2.16.76.1.8.1, 5.2.1.1.6). In the artifacts it holds `Type = "Sig"`, `Filter = "PBAD_PAdES"`, `SubFilter = "PBAD.PAdES"`, and the presence of `Contents` and `ByteRange`.
- **Revocation** for end-entity and CA certificates: CRL or OCSP. In the artifact this is `eitherCheck` (5.2.2.2).

Why 1.2 was revoked is stated in Nota Técnica ITI nº 16/2025 (Q-01, resolved): its Filter and SubFilter values carried a trailing space. The artifact confirms it: PA 1.2 holds `"PBAD_PAdES "` and `"PBAD.PAdES "` (UTF8String, 11 bytes), while 1.1 and 1.3 hold the values without it [V].

### 2.1 The policy hash placed in a signature

- **[N]** DOC-ICP-15.03 v9.1, Table A.1, note 2: the hash in `id-aa-ets-sigPolicyId` must be the **internal** hash stored in the PA itself, **not** the hash of the PA file published in the LPA.
- **[V]** For all four versions, the internal hash equals SHA-256 over the DER of `signPolicyHashAlg` concatenated with `signPolicyInfo`. That is the `SignaturePolicy` content without the trailing `signPolicyHash`. It is not the hash of `signPolicyInfo` alone. This was reproduced in the E7a research script and again in spike S3.
- **[V]** The LPA's `policyDigest` equals the SHA-256 of the whole PA file for all four versions. It is used to authenticate the downloaded artifact, never to fill the signature.

The two values must never be confused. Spike S4 shows that a signature carrying the file hash is classified as a hash mismatch.

### 2.2 Attribute encoding

- **Qualifier [N].** Note 1 recommends `sigPolicyQualifiers`. When used, it must hold exactly one qualifier of type `spuri` (1.2.840.113549.1.9.16.5.1) pointing to the PA URL.
- **Hash `AlgorithmIdentifier` [N].** Note 3 *recommends* omitting `parameters` in the SHA-2 `AlgorithmIdentifier` in `SignedData.digestAlgorithms`, `SignerInfo.digestAlgorithm` and `SignaturePolicyId.sigPolicyHash.hashAlgorithm`.
  - **[V] Today:** asn1crypto 1.5.1 encodes `DigestAlgorithm({'algorithm': 'sha256'})` with an explicit NULL, so the Engine's current CMS (through pyHanko) carries NULL parameters in `digestAlgorithms` and `digestAlgorithm`.
  - **[N] Errata E-8:** RFC 5754 §2 (cited by DOC-ICP-15.03 [11]) says implementations MUST *generate* SHA-2 AlgorithmIdentifiers with absent parameters and MUST accept both. R-1 is therefore a deviation from an RFC generation rule, not only from the ICP recommendation. Field-by-field rules are in the plan §21.2: `sha256WithRSAEncryption` keeps NULL (RFC 4055 §5), the PKCS#1 v1.5 DigestInfo keeps NULL (RFC 8017 §9.2), ESSCertIDv2 omits its default (RFC 5035).
  - **[V] Fix for the policy hash:** passing `'parameters': None` produces the encoding without NULL.
- **ESSCertIDv2 [N].** Note 4: do not encode `ESSCertIDv2.hashAlgorithm` when it is the default SHA-256. The note is written for CAdES 2.1 policies; applying it to PAdES is an interpretation.
  - **[V]** pyHanko already omits it.

## 3. CMS elements for PAdES AD-RB 1.3

| Element | Requirement | Value / format | Normative reference | Engine today (`main` 3b72bcb) | Action |
|---|---|---|---|---|---|
| `SignedData` | O | version 1, `eContent` absent (detached) | 15.03 Title 11, 5.2.1.1.1 | Implemented | Keep |
| `digestAlgorithms` / `SignerInfo.digestAlgorithm` | O | SHA-256 (policy also allows SHA-512) | 5.2.3.1.1.1; A.1 note 3 | SHA-256 with NULL parameters | Keep SHA-256; NULL omission is a recommendation (R-1, decision D-08) |
| `signatureAlgorithm` | O | sha256WithRSAEncryption, ≥ 2048 bits | 5.2.3.1.1.1–2 | Implemented (RSA PKCS#1 v1.5 + SHA-256, ≥ 2048) | Keep; the Engine supports a subset of the allowed algorithms |
| `SignerInfo.sid` | O | issuerAndSerialNumber (pyHanko) | CMS (RFC 5652) | Implemented | Keep |
| `id-contentType` | O | `id-data` | A.14; 15.01 2.2.1.3 c | Implemented | Keep |
| `id-messageDigest` | O | SHA-256 of the ByteRange | A.14 | Implemented | Keep |
| `id-aa-signingCertificateV2` | O | one ESSCertIDv2, signer only, `hashAlgorithm` omitted (default SHA-256) | A.14; 5.2.1.1.4; A.1 note 4 [I for PAdES] | Implemented (pyHanko omits the default) | Keep; E7c checks "signer only" |
| `id-aa-signingCertificate` (v1) | ND | — | A.14 | Not produced | Verify absence (E7c) |
| `id-aa-ets-sigPolicyId` | O | OID 2.16.76.1.7.1.11.1.3; hash = internal policy hash, SHA-256 without parameters; optional single `spuri` qualifier | A.14; Title 11 5.2.1.1.2; A.1 notes 1–3 | **Not implemented** (attribute set fixed at three in `cms/bindings.py`) | E7b |
| `id-aa-ets-signerAttr` | P | — | A.14 | Not produced | Not used |
| `id-signingTime` | ND | — | A.14; 15.02 | Not produced (pyHanko PAdES mode) | Keep; E7c rejects presence |
| `id-aa-ets-signerLocation` | ND | use `/Location` | A.14; 15.02 | Not produced | E7c rejects presence |
| `id-aa-ets-contentTimeStamp` | P | — | A.14 | Not produced | Not used in RB |
| `adbe-revocationInfoArchival` | ND | — | A.14 | Not produced | E7c rejects presence |
| `cms-algorithm-protection` (1.2.840.113549.1.9.52) | not listed in A.14 | — | A.14 | Not produced (pyHanko omits it in PAdES mode) [V] | Keep absent; treat as unknown signed attribute [I] |
| Unsigned attributes | none mandatory; `signatureTimeStampToken` P for RB | — | A.15 | Engine refuses unsigned attributes | Keep (RB without time-stamp) |
| `SignedData.certificates` | O | at least the signer certificate | 5.2.1.1.5 | Implemented (signer + supplied chain) | Keep |
| `SignedData.crls` | — | not required for RB | — | Absent | Keep |

O = mandatory, P = optional, ND = forbidden.

## 4. PDF structure

| Item | Requirement | Source | Engine today | Note |
|---|---|---|---|---|
| `/Type` | O, `/Sig` | A.18; PA extension | `/Sig` | — |
| `/Filter` | O, **`/PBAD_PAdES`** | A.18 (default value, mandatory); PA extension value | `/Adobe.PPKLite` (hard-coded in pyHanko `PdfSignedData`) | Gap G-02. Whether the PA-mandated value is binding is a decision (D-02). [I] it is, because the extension carries the value. |
| `/SubFilter` | O, **`/PBAD.PAdES`** | A.18; PA extension | `/ETSI.CAdES.detached` | Gap G-02; pyHanko supports `SigSeedSubFilter.PBAD_PADES` and treats it as PAdES (no `signingTime`) [V] |
| `/Contents`, `/ByteRange` | O | A.18 | Implemented | — |
| `/Cert` | ND | A.18; 15.02 | Not written | — |
| `/Reference`, `/Changes`, `/Name`, `/M`, `/Location`, `/Reason`, `/ContactInfo`, `/V`, `/Prop_Build`, `/Prop_AuthTime` | P | A.18 | pyHanko writes `/M` (system time) | `/M` is a claimed, untrusted time |
| `/R`, `/Prop_AuthType` | ND | A.18 | Not written | E7c rejects presence |
| DSS / VRI and `PBAD_PolicyArtifacts`, `PBAD_LpaArtifacts`, `PBAD_LpaSignatures` | Mandatory only when the PA carries `br_ext_dss` (2.16.76.1.8.2) | 15.03 extensions 2.2, 2.4; 15.01 2.2.3.12 | Not written | The AD-RB PA has no `br_ext_dss` [V], so the DSS is optional for RB [I]. Verifiers should use these artifacts when present (15.01 2.2.3.12). |
| Multiple / serial signatures | Allowed | Title 11 item 4; 15.01 2.2.2.6 b, 2.2.3.8 b | Implemented (E6), new field per signature | Every signature is validated individually (2.2.3.8) |
| Scripts | The user must be warned when the PDF has scripts | 15.01 2.2.1.4 | Not detected | Gap G-09 (decide at the Hub/report level) |
| DocMDP / FieldMDP / certification | Not regulated by the PA | — | E6 controls; the Engine never certifies | SignPort decision, not normative |
| Visible appearance, field name | Not regulated | — | Invisible field `SignPort-<id>` | SignPort decision |

## 5. Certificate profile and trust

- **Anchors [N][V].** PAdES AD-RB 1.2/1.3 name AC Raiz v5 and v12; 1.0/1.1 name v2 (expired 21/06/2023) and v5. The v5 and v12 certificates downloaded from the AC-Raiz repository are byte-identical to the anchors embedded in the PA 1.3 artifact (v5 also in PA 1.1). This cross-checks two official channels.
- **Other roots [V].** The repository lists v1…v13, including v10 (SSL) and v11 (code signing). These are not signature anchors for AD-RB and must not be accepted for it.
- **Acceptable certificate policies [N].** Version 1.0 restricts them to A1–A4 OIDs. From 1.1 on, the set is empty, i.e. no restriction by certificate-policy OID.
- **Key Usage / EKU for signature certificates [N]** (DOC-ICP-04 v8.3, 7.1.2.4 f):
  - Key Usage is critical and must contain `digitalSignature`. It *may* contain `keyEncipherment` and `nonRepudiation`.
  - EKU is non-critical and holds at least `clientAuth` or `emailProtection`.
  - **Consequence:** the Engine's synthetic profile requires `nonRepudiation`. An ICP-Brasil profile must not (gap G-06).
- **Mandatory extensions [N]** (7.1.2.2): AKI, Key Usage, Certificate Policies, CRL DP (two URLs) and AIA (caIssuers; OCSP optional for non-SSL).
- **Revocation [N].** CRL or OCSP for the end entity and the CAs. This matches the Engine's strict `CRL_OR_OCSP_REQUIRED` [V].
- **Algorithms [N].** These are the PA constraints above. The Engine supports RSA-2048+/SHA-256 only, which is allowed.

## 6. Holder identification (DOC-ICP-04 v8.3, 7.1.2.2 and 7.1.2.3) [N]

- **Encoding.** Each otherName value is an OCTET STRING or a PrintableString. Missing numbers are zero-filled. Variable-length numbers are left-padded with zeros. Only A–Z and 0–9 are allowed.
- **Natural person (PF).** Three mandatory otherNames:
  - 2.16.76.1.3.1: birth date `ddmmaaaa` (8), CPF (11), NIS (11), RG (15), RG issuer + UF (up to 10, only the positions used);
  - 2.16.76.1.3.6: CEI (12);
  - 2.16.76.1.3.5: voter ID (title, zone, section, municipality/UF).
  - Optional ones: professional council 2.16.76.1.4.2.n, RIC 2.16.76.1.3.9, public servant 2.16.76.1.3.11.
- **Legal person (PJ).** Four mandatory otherNames:
  - 2.16.76.1.3.4: the **responsible person's** birth date, CPF, NIS, RG and issuer, same layout as 3.1;
  - 2.16.76.1.3.2: responsible person's name;
  - 2.16.76.1.3.3: CNPJ (14);
  - 2.16.76.1.3.7: CEI of the PJ (12).
- **Subject [N].** `CN` holds the holder's name (PF) or business name (PJ). The norm does not define the CPF as part of the CN, so the Engine must not parse it from there.
- **`OU=<CNPJ>` in the Subject (errata E-7) [N].** By DOC-ICP-04 7.1.4.1 this OU is the CNPJ of the registration authority (AR) that identified the holder, never the holder's CNPJ. Example: the LPA signer's Subject has `OU=00394411000109` while its holder CNPJ (otherName 2.16.76.1.3.3) is `04039532000193`.
- **Mapping to P0 `icp_brasil_holder_cpf`** [I, see the plan]:
  - filled only from 2.16.76.1.3.1 of a PF certificate;
  - never from 2.16.76.1.3.4, which is the PJ's responsible person, not the holder;
  - never from the Subject.
  - **Gap (G-08):** P0 has no field for the CNPJ or the responsible person.
- **Presence vs validation.**
  - A CPF with valid check digits only means the field is well formed.
  - The holder's identity is attested by the certificate, which needs a valid chain at a trusted reference time.
  - The Engine must not claim more than "present and well formed" from the field alone.

## 7. Spikes

All three spikes ran with the pinned environment of `apps/engine`:
- versions: Python 3.13.18, pyHanko 0.38.2, pyhanko-certvalidator 0.33.0, asn1crypto 1.5.1, cryptography 50.0.2, OpenSSL CLI;
- inputs: synthetic PKI from `tests/support/pki.py` and a synthetic PDF from `tests/support/pdfs.py`;
- scripts: kept outside the repository (job scratch directory, disposable) and run as `apps/engine/.venv/bin/python <spike>.py`. No production module was changed.

### S3 — generating AD-RB 1.3 with interrupted signing [V]

**Method:**
- pyHanko's documented low-level API, `PdfCMSEmbedder.write_cms`, with a `SignatureObject(subfilter=PBAD_PADES)` whose `/Filter` was set to `/PBAD_PAdES` before the digest;
- the signed attributes come from `ExternalSigner.signed_attrs(..., attr_settings=PdfCMSSignedAttributes(cades_signed_attrs=CAdESSignedAttrSpec(signature_policy_identifier=…)), use_pades=True)`;
- the synthetic key signed SHA-256(DER(signed attributes)) outside pyHanko, and `async_sign_prescribed_attributes` assembled the CMS.

**Independent checks** (asn1crypto, cryptography and the OpenSSL CLI, not pyHanko's validator):
- signed attributes are exactly contentType, messageDigest, sigPolicyId and signingCertificateV2, in DER SET order. There is no `signingTime` and no `cms-algorithm-protection`;
- `messageDigest` = SHA-256 of the ByteRange;
- the policy OID is 2.16.76.1.7.1.11.1.3, and the policy hash equals the PA internal hash;
- the hash `AlgorithmIdentifier` is encoded without parameters when `'parameters': None` is passed;
- there is one `spuri` qualifier with the PA URL;
- the signed attributes re-encode byte-identically;
- RSA PKCS#1 v1.5 over SHA-256(signed attributes) verifies with the certificate's public key;
- `openssl cms -verify -noverify` over the ByteRange succeeds;
- `SignedData.certificates` includes the signer;
- the signature dictionary has `/Type /Sig`, `/Filter /PBAD_PAdES`, `/SubFilter /PBAD.PAdES` and `/M`;
- pyHanko reads the result: coverage ENTIRE_FILE, `validate_sig_integrity` intact and valid.

**Limits found:**
- **`/Filter` is hard-coded.** The Engine today uses `PdfSigner.async_digest_doc_for_signing`, which always writes `/Adobe.PPKLite` (in `PdfSignedData.__init__`). Producing `/PBAD_PAdES` therefore requires moving the preparation to `PdfCMSEmbedder` (documented API) or adding a pyHanko extension point (not available in 0.38.2). Plan decision D-03.
- **Attribute set.** `ExternalSigner` alone produces the right set. The current freeze-then-sign flow (attributes frozen at preparation, signature verified before the CMS is built) is unchanged by adding the policy attribute.
- **NULL parameters.** `SignedData.digestAlgorithms` and `SignerInfo.digestAlgorithm` keep NULL parameters (R-1). Changing them would need post-processing outside pyHanko, and that is not proposed.

### S4 — classifying the policy attribute [V]

A classifier over the DER signed attributes and a registry pinned from the official PA artifacts (never from the signature) distinguished:

| Case | Result |
|---|---|
| Valid 1.3 | identifier matches (attribute only, not conformance) |
| Absent | `POLICY_ABSENT` |
| Unknown OID | `POLICY_UNKNOWN` |
| Wrong hash | `POLICY_HASH_MISMATCH` |
| LPA file hash used | `POLICY_HASH_MISMATCH` (detected as file hash) |
| SHA-512 hash algorithm | `POLICY_HASH_ALGORITHM_INVALID` |
| NULL parameters | recommendation deviation |
| Duplicate attribute | `POLICY_ATTRIBUTE_DUPLICATED` |
| Two values in one attribute | `POLICY_ATTRIBUTE_MULTIVALUED` |
| Malformed value | `POLICY_ATTRIBUTE_MALFORMED` |
| Truncated set | `MALFORMED_SIGNED_ATTRIBUTES` |
| AD-RB 1.1 | recognized, not implemented |
| AD-RT 1.3 | known, not supported |
| AD-RB 1.2 | known, revoked |
| Valid 1.3 but 1.1 expected | `POLICY_UNEXPECTED` |

The codes are provisional spike labels.

**Lesson:** asn1crypto reads an encoded NULL `parameters` as `None`, the same as an absent field. Detecting it requires comparing the raw DER.

### S5 — holder identifiers [V]

Synthetic certificates were built with the otherName layouts of DOC-ICP-04 v8.3. The CPF used is derived from a fixed pattern (`000000001` plus check digits), is not associated with anyone, and is not a real holder.

The extractor distinguished:
- CPF present with valid check digits, in OCTET STRING and in PrintableString form, with and without RG/issuer;
- UTF8String or INTEGER value: malformed;
- zero-filled CPF: not available;
- invalid check digits and repeated digits: present but invalid;
- wrong length, lowercase or symbols, non-digit CPF: malformed;
- repeated 3.1, or 3.1 together with 3.4: ambiguous;
- PJ certificate: holder CPF not applicable (CNPJ present; the 3.4 CPF belongs to the responsible person);
- no ICP otherName: absent;
- CN containing `NAME:CPF`: ignored.

`cryptography` refuses to *build* an otherName whose value is not DER. How it behaves when *parsing* such a certificate must be tested in E7c (see the plan, T-H*).

## 8. pyHanko 0.38.2 capabilities and limits

**Supported [V]:**
- `CAdESSignedAttrSpec.signature_policy_identifier`, `SigPolicyQualifierInfo` (`sp_uri`, `sp_unotice`, `sp_doc_specification`) and the `signature_policy_store` attribute;
- `ExternalSigner` with prescribed attributes;
- `SigningCertificateV2Provider`;
- `SigSeedSubFilter.PBAD_PADES` treated as PAdES (`use_pades`);
- validation of embedded signatures with `/SubFilter /PBAD.PAdES`;
- `PdfCMSEmbedder` for full control of the signature dictionary;
- `KeyUsageConstraints` for KU/EKU.

**Not supported:**
- **Policies are not understood.** The policy identifier is "taken at face value", and pyHanko never checks a policy (docstring of `signature_policy_identifier`). All AD-RB rules are the Engine's responsibility.
- **`/Filter` override through `PdfSigner`.**
- **otherName interpretation.** ICP-Brasil fields are opaque to pyHanko and certvalidator.
- **LPA processing.**
- **Seed values:** `SigSeedSubFilter(...)` raises on unknown subfilters only in seed-value checks; the Engine does not use them.

**Verdict.** The selected profile (AD-RB PAdES 1.3, RSA/SHA-256) can be produced with pyHanko 0.38.2 without changing the cryptographic mechanism or adding dependencies, on two conditions:
- the preparation builds the signature dictionary through `PdfCMSEmbedder` (or an equivalent documented path);
- the Engine implements the policy checks itself.

Java DSS (ADR-0003 fallback) is not needed for generation. Interoperability with VALIDAR and readers remains an E8 gate.

## 9. Engine findings (no production change in E7a)

| ID | Finding | Severity | Proposal |
|---|---|---|---|
| F-01 | A preparation requested with `policy = icpbr-pades-rb` is accepted, and its `Preparation` echoes that policy, but the CMS carries no `sigPolicyId`. The label is not backed by the content. There is no HTTP API yet (E9), and E5 never reports `policy = passed`, so nothing claims conformance. Still, the persisted preparation and artifact are labelled with a policy they do not satisfy. | Medium (labelling, not cryptography) | E7b: produce the policy, or refuse it, at preparation. Pending preparations created before E7b are refused at completion (D-06). |
| F-02 | `pdf/signature_field.py` hard-codes `/SubFilter /ETSI.CAdES.detached`, and `cms/bindings.py` hard-codes the three-attribute set. Both are correct for E6 but block AD-RB. | Info | E7b: derive both from the bound policy profile. |
| F-03 | An unknown policy raises `VALIDATION_FAILED` in `service.py`, while P0 defines `UNSUPPORTED_POLICY`. | Low | E7b/E9: use `UNSUPPORTED_POLICY` for a policy that is known but not enabled. |
| F-04 | The synthetic validation profile requires `nonRepudiation`. Applied to real ICP-Brasil certificates, it would reject valid ones (DOC-ICP-04 7.1.2.4 f makes it optional). | Info (synthetic only today) | E7c: a separate `icp-brasil` profile. |

None of these is a critical defect: no conformance is claimed and the cryptographic guarantees hold.

## 10. Open normative questions

| ID | Question | Why it matters | How to resolve |
|---|---|---|---|
| Q-01 | Why was AD-RB 1.2 revoked one month after publication, and what differs between 1.2 and 1.3? | Choice of version; validating 1.2 signatures made before 23/07/2025 | **Resolved (02/12/2026):** Nota Técnica 16/2025 — trailing space in Filter/SubFilter; confirmed in the artifact. The Nota dates IN 33 "10/07/2025", the IN text says 12/06/2025 (recorded, no technical effect) |
| Q-02 | Is `/Filter /PBAD_PAdES` mandatory for acceptance by VALIDAR, and do common readers (Adobe) display such signatures? | Interoperability vs conformance | E8 evidence with both values; decision D-02 |
| Q-03 | Do VALIDAR's checks depend on the NULL `parameters` recommendation (A.1 note 3)? | R-1 | Superseded by RFC 5754 §2 (errata E-8): generate without parameters in E7b.2; E8 only confirms acceptance |
| Q-04 | What time reference does a validator use for AD-RB without a time-stamp (`/M` is claimed, untrusted)? DOC-ICP-15.01 2.2.3.11 requires Tdec ∈ Ivu, Tref ∈ Ivu and Tdec < Tref, using the DOC-ICP-15 item 6.12 definitions. | Policy period and historical validity | **Mostly resolved by DOC-ICP-15 v4.0 §6.12** (errata E-2, plan §10.3): Tdec = declared `/M` (unreliable source), Tref = verification instant. Open: the signing-period rule (plan §21.3) |
| Q-05 | Is an unknown or unlisted signed attribute (e.g. `cms-algorithm-protection`) forbidden under AD-RB? Table A.14 lists only some attributes. | Strictness of E7c | Treat as "not allowed by the profile" (indeterminate) until clarified [I] |
| Q-06 | The LPA's `nextUpdate` (01/01/2027) passes during the project. How should validation behave with a stale LPA? | Policy revocation status | **Decided** (D-05/D-05b, ADR-0015): no tolerance; indeterminate validation, refused generation |
| Q-07 | Does VALIDAR's verification report distinguish RB conformance from cryptographic validity, and in which terms? | E8 acceptance criteria | E8 |
| Q-08 | Redistribution rights for PA, LPA and root certificates (SPEC L08) | Packaging of the policy bundle | Legal review before P8; the Engine loads them from an operator-provided directory meanwhile |
| Q-09 | Is DOC-ICP-15 v3.0 (2015) still the current overview, or was it consolidated by a later act? | Citation hygiene | **Resolved:** v4.0, Res. CG ICP-Brasil nº 182 of 18/02/2021 (https://repositorio.iti.gov.br/resolucoes/Resolucao182_DOC-ICP-15.htm) |

## 11. Complementary references (review of 02/12/2026)

All retrieved on 02/12/2026; SHA-256 of the retrieved bytes in `sources.json`.

| Reference | Version | Applicability | Requirement used |
|---|---|---|---|
| DOC-ICP-15 | 4.0 (Res. 182/2021) | E7c | §6.12, Tables 2–3: Tdec declared (`/M`, unreliable), Tref verification instant, Ivu |
| DOC-ICP-01.01 | 6.0 (IN 22/2022 + IN 35/2026) | E7b, E7c | Item 2 "Assinaturas Digitais ICP-Brasil" (SHA-1/256/512, SHAKE-256; RSA/ECDSA/EdDSA, ml-dsa-44), end-user key RSA 2048, CA/CRL/OCSP suites. The PA 1.3 is stricter for the signature; DOC-ICP-01.01 governs the chain's algorithms |
| DOC-ICP-12 | 2.1 (Res. 172/2020) | only with time-stamps | Chapter 7 (ETSI TS 101 861 + RFC 3161, nonce, accuracy, licence field, timeStamping EKU) |
| Nota Técnica ITI 16/2025 | SEI 0746523 | E7b.1 registry | Revocation of PAdES 1.2: Filter/SubFilter with trailing space |
| `LPAv2.asn` (ITI) | as published (sha256 matches `LPAv2_asn-sha256.txt`) | E7b.1 | `LPA ::= SEQUENCE { version Version DEFAULT v2(0), policyInfos SEQUENCE OF PolicyInfo, nextUpdate GeneralizedTime }`; `PolicyInfo ::= SEQUENCE { signingPeriod, revocationDate OPTIONAL, policyOID, policyURI IA5String, policyDigest OtherHashAlgAndValue }` |
| RFC 3125 | 2001 | E7b, E7c | §3.1 `SignaturePolicy`; hash "calculated without the outer type and length fields"; `SigningPeriod` |
| ETSI TR 102 272 | V1.1.1 (2003-12) | E7b, E7c | Same structure and hash rule as RFC 3125 (clause on SignaturePolicy) |
| ETSI TS 101 733 | V1.7.4 (2008-07) | E7b, E7c | §5.8.1 signature-policy-identifier; ASN.1 policy hashed without outer T/L; a zero `hashValue` means "unknown" and must never be treated as a match; §5.7.3 signing-certificate-v2 |
| ETSI TS 102 778-3 | V1.2.1 (2010-07) | E7b, E7c | PAdES-EPES: signature-policy-identifier shall be present (4.5.1), signing-time shall not be used (4.5.3), `/Cert` not used (4.4.3); 4.x(e) mandates `ETSI.CAdES.detached`, which ICP-Brasil replaces by `PBAD.PAdES` (national rule prevails for AD-RB; interoperability gate Q-02) |
| RFC 5035 | 2007 | E7b, E7c | ESSCertIDv2 `hashAlgorithm DEFAULT {id-sha256}` |
| RFC 5652 | 2009 | E7b, E7c | SignedData/SignerInfo; DER of signed attributes |
| RFC 5754 | 2010 | E7b.2 | §2 SHA-2 AlgorithmIdentifier: generate absent, accept absent and NULL |
| RFC 4055 | 2005 | E7b.2 | §5 sha*WithRSAEncryption parameters MUST be NULL, accept absent |
| RFC 3370 | 2002 | E7c | rsaEncryption/sha1WithRSA parameters NULL |
| RFC 8017 | 2016 | E7b.2 | §9.2 note 1: DigestInfo DER prefix with NULL |

**ITI identity for the LPA signer.** DOC-ICP-15.03 Annex 3 4.4 requires an ITI legal-person certificate issued by an accredited AC. The observed LPA signer carries CNPJ 04039532000193 in otherName 2.16.76.1.3.3. The ITI's official page "Licitações e Contratos" links to `pncp.gov.br/app/pca/04039532000193`, which corroborates the CNPJ. Formal confirmation with the ITI is recommended before E8 (plan §21.3).
