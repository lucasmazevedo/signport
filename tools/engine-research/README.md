# Engine research tools (development only)

Material that previously existed only in temporary directories of the original development machine. It is kept here so P1 E7 can continue on another machine. None of it is shipped, imported by the Engine or run by CI (CI lints and tests `apps/engine` only).

Never store here: secrets, real certificates or keys, PFX/P12 files, personal data, official ICP-Brasil artifacts (redistribution not verified, SPEC §23 L08), generated PDFs, databases, virtual environments or worktrees.

## Mutation batteries (`mutation/`)

Each `mutate_<battery>.py` applies one targeted source mutation at a time inside an isolated worktree (`MUT_ENGINE`), runs the relevant tests, restores `src/` byte-for-byte and reports `DETECTED`, `SURVIVED` or `NOT APPLIED`. `NOT APPLIED` means the anchor text no longer matches: re-anchor it, never delete the mutation silently.

| Battery | Mutations | Scope | Tests run |
|---|---|---|---|
| `e3e4` | 42 | persistence, finalization, recovery, keys, catalog (E3–E4 review) | whole Engine suite (slow, ~3.5 min each) |
| `e5a` | 32 | trust store, strict revocation, certificate validation | subset |
| `e5b` | 29 | reports, persistence, migration, rewrap | subset |
| `e5c` | 50 | guarded online revocation fetching | subset |
| `e6a` | 39 | incremental preparation, DocMDP/FieldMDP | subset |
| `e6b` | 25 | multi-signature validation | subset |
| `e6r` | 12 | E6 review corrections | subset |
| `e7b1` | 58 | ICP-Brasil policy foundation | E7b.1 tests + `test_bindings.py` |

Usage, from the repository root (requires `uv`, `rsync`, OpenSSL and full Git history for the legacy-Engine tests):

```bash
tools/engine-research/mutation/run_battery.sh e7b1            # whole battery
tools/engine-research/mutation/run_battery.sh e3e4 N18 N21    # selected ids
MUT_ROOT=/some/scratch tools/engine-research/mutation/run_battery.sh e5a
```

Recorded results and equivalences are documented in the stage notes: `P1-E5-review.md`, `P1-E6-review.md` and `P1-E7b1-policy-foundation.md`. Known classifications:
- **Equivalent:** C50, original C23, D06 and P48 (P48 is still under review, E7B1 handoff).
- **Obsolete:** B21.

## Spikes (`spikes/`)

| Spike | Purpose | Needs official artifacts |
|---|---|---|
| `s2_e6a_spike.py` | E6a pyHanko behaviour (run from `apps/engine`) | no |
| `s3_adrb_generation.py` | AD-RB 1.3 CMS via `PdfCMSEmbedder` with PBAD dictionary, independent checks | yes (PA 1.3) |
| `s4_policy_classification.py` | classification of the policy attribute | yes (PA 1.0–1.3) |
| `s5_holder_identity.py` | ICP-Brasil holder otherName extraction (synthetic) | no |
| `s6_pbad_e6_compat.py` | PBAD signatures against the E6 inventory, mixed documents, DocMDP | yes (PA 1.3) |

Run them with the Engine environment: `apps/engine/.venv/bin/python tools/engine-research/spikes/<spike>.py`.
- Spikes that need official files read them from `SIGNPORT_ICP_ARTIFACTS`.
- S3 writes its PDF to `SIGNPORT_SPIKE_OUT` (default: current directory). Never commit it.

## Official artifacts

`fetch_official_artifacts.py <dir outside the repo>` downloads every entry of `docs/references/icp-brasil/sources.json` that has a stable SHA-256 and verifies it. Notes:
- A mismatch is reported, not silently accepted.
- Some consolidated normative pages on `repositorio.iti.gov.br` may be republished when amended. Treat a mismatch there as "new version to review", never as a reason to update the manifest blindly.

## Interoperability harness (`interop/`, P1 E8)

Development-only tooling to run the real Engine step by step with an ICP-Brasil certificate in a controlled, local procedure (`docs/plans/P1-E8-real-certificate-interoperability.md` §8). It is never a public API, never an Engine dependency and never part of CI with real material.

| File | Role |
|---|---|
| `signport_interop.py` | `init`, `provision`, `pdf`, `diagnose`, `prepare` (process A), `complete` (process B), `verify`, `cleanup`, all inside a private 0700 workdir outside the repository |
| `external_signer.py` | separate signer process, which never imports the Engine. `export-public` writes the public certificates only. `sign` re-derives the digest from the document before any key use and asks for a typed confirmation. Backends: `--pkcs12` or `--keychain-cn` |
| `keychain_signer.swift` | macOS Security.framework helper: exact-CN identity, `rsaSignatureDigestPKCS1v15SHA256` over the precomputed digest, no key export. Compiled by the operator into the workdir |

Limits: a controlled local environment only. It is not a security boundary against malicious processes running under the same UID, implements no authenticated remote authorization, does not replace P1.5 or the P2 Desktop and is not a production signer. The Keychain backend always requires an interactive terminal and the typed `SIGN`; `--password-stdin` is refused with it.

Synthetic tests: `apps/engine/tests/integration/test_e8_interop_harness.py`. They use the lab PKI only, and a portable test double stands in for the Keychain helper.
