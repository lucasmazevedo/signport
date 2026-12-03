# SPDX-License-Identifier: AGPL-3.0-or-later
"""The normative basis this build trusts (E7B1-R04): registry, LPA signer identity and anchors.

Separation required by the review:

- **Official identity and anchors** are constants of the build (``OFFICIAL_BASIS``): the ITI CNPJ
  of the LPA signer and the AC Raiz v5/v12 certificate hashes. They are never read from the
  environment, a file, a manifest or any request, and no public function accepts a substitute:
  every normative decision reads ``current_basis()``.
- **Synthetic identities and anchors** exist only in tests. Tests replace the module attribute
  ``_ACTIVE`` (``monkeypatch``); a production process has no mechanism to do so.

A bundle provisioned by the operator can only supply artifacts (PA, LPA, evidence); it can never
change who the LPA signer must be or which roots may anchor it.
"""

from dataclasses import dataclass

from signport_engine.policies.icp_brasil.registry import REGISTRY, ROOT_V5, ROOT_V12, SignaturePolicy

# ITI CNPJ: otherName 2.16.76.1.3.3 of the official LPA signer, corroborated by the ITI's own
# page "Licitações e Contratos" (PNCP link). See sources.json, plan §21.3 (formal confirmation
# with the ITI recommended before E8).
ITI_CNPJ = "04039532000193"
# DOC-ICP-15.03 v9.1 Annex 3, 4.4: ITI legal-person certificate under an accredited AC. The
# anchors allowed for it are the ones the generation policy (AD-RB 1.3) allows: AC Raiz v5, v12.
LPA_SIGNER_ANCHORS: tuple[str, ...] = (ROOT_V5, ROOT_V12)


@dataclass(frozen=True, slots=True)
class NormativeBasis:
    registry: tuple[SignaturePolicy, ...]
    lpa_signer_cnpj: str
    lpa_signer_anchors: tuple[str, ...]


OFFICIAL_BASIS = NormativeBasis(REGISTRY, ITI_CNPJ, LPA_SIGNER_ANCHORS)
_ACTIVE: NormativeBasis = OFFICIAL_BASIS


def current_basis() -> NormativeBasis:
    """The basis every normative decision uses (read at call time, never cached by callers)."""
    return _ACTIVE
