# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
import os
import sys
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from hypothesis import settings

sys.path.insert(0, str(Path(__file__).parent))

from support import normative
from support.pdfs import synthetic_pdf
from support.pki import LabPki, build_lab_pki, make_crl

from signport_engine.pdf.external_signing import (
    PreparedSignature,
    prepare_external_signature,
    sha256_hex,
)

# E10.4: property-based tests. The routine profile ("ci") is bounded and REPRODUCIBLE
# (derandomized, no example database, no deadline flakiness); longer local campaigns:
#   SIGNPORT_HYPOTHESIS_PROFILE=long uv run pytest tests/unit/test_e10_properties.py
# ("long": random seeds, 2000 examples per property, examples kept in .hypothesis/).
settings.register_profile(
    "ci", max_examples=60, derandomize=True, database=None, deadline=None, print_blob=True
)
settings.register_profile("long", max_examples=2000, deadline=None, print_blob=True)
settings.load_profile(os.environ.get("SIGNPORT_HYPOTHESIS_PROFILE", "ci"))

ENGINE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_ROOT.parents[1]
PROTOCOL_ROOT = REPO_ROOT / "packages" / "protocol"


def run[T](coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


@pytest.fixture(scope="session")
def pki() -> LabPki:
    return build_lab_pki()


@pytest.fixture(scope="session")
def synthetic_normative(
    pki: LabPki, tmp_path_factory: pytest.TempPathFactory
) -> normative.SyntheticNormative:
    return normative.build(pki, tmp_path_factory.mktemp("normative"))


@pytest.fixture(autouse=True)
def synthetic_policy_environment(
    synthetic_normative: normative.SyntheticNormative,
) -> Iterator[normative.SyntheticNormative]:
    """E7b.2: ``icpbr-pades-rb`` is AD-RB only, so every Engine a test opens gets a synthetic
    basis (registry, LPA signer identity, anchor), a provisioned synthetic bundle and the lab
    root as trust store. Modules that manage their own basis override this fixture."""
    from signport_engine.policies.icp_brasil import basis

    with pytest.MonkeyPatch.context() as patch:  # independent of the tests' own monkeypatch.undo()
        patch.setattr(basis, "_ACTIVE", synthetic_normative.basis)
        patch.setattr(normative, "ACTIVE", synthetic_normative)
        yield synthetic_normative


@pytest.fixture(scope="session")
def crls(pki: LabPki) -> list[x509.CertificateRevocationList]:
    return [make_crl(pki.root), make_crl(pki.intermediate)]


@pytest.fixture(scope="session")
def pdf() -> bytes:
    return synthetic_pdf()


@pytest.fixture
def prepare(pki: LabPki, pdf: bytes) -> Callable[..., PreparedSignature]:
    def _prepare(document: bytes = pdf, **overrides: Any) -> PreparedSignature:
        kwargs: dict[str, Any] = {
            "expected_document_sha256": sha256_hex(document),
            "certificate_der": pki.signer.der,
            "chain_der": pki.chain_der,
        }
        kwargs.update(overrides)
        return run(prepare_external_signature(document, **kwargs))

    return _prepare
