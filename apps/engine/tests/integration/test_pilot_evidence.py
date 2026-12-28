# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""ADR-0025: the evidence the pilot host checks is what the Engine really prepared."""

import base64
import hashlib
import importlib.util
import re
import uuid
from pathlib import Path

import pytest
from asn1crypto import cms
from conftest import run
from support.pdfs import synthetic_pdf
from support.pki import NOW, LabPki

from signport_engine import service
from signport_engine.pdf.external_signing import sha256_hex, signature_field_name
from signport_engine.policies.icp_brasil import basis

_SOURCE = Path(__file__).resolve().parents[4] / "tools" / "pilot" / "pilot_evidence.py"
_SPEC = importlib.util.spec_from_file_location("pilot_evidence", _SOURCE)
assert _SPEC
assert _SPEC.loader
pilot_evidence = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pilot_evidence)


def test_the_exported_files_prove_the_digest_is_over_the_document(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "prepare_adrb_signature", service.prepare_adrb_signature)
    evidence = tmp_path / "binding"
    evidence.mkdir()
    pilot_evidence.install(evidence)
    document = synthetic_pdf()

    prepared = run(
        service.prepare_adrb_signature(
            document,
            policy=next(p for p in basis.current_basis().registry if p.generation_enabled),
            signing_time=NOW,
            expected_document_sha256=sha256_hex(document),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
            field_name=signature_field_name(str(uuid.uuid4())),
        )
    )

    digest = base64.b64decode(prepared.signed_attributes_digest_b64)
    pdf = (evidence / f"{digest.hex()}.pdf").read_bytes()
    attributes = (evidence / f"{digest.hex()}.attrs").read_bytes()
    assert hashlib.sha256(attributes).digest() == digest
    assert pdf.startswith(document)

    found = list(re.finditer(rb"/ByteRange\s*\[\s*0\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf))[-1]
    start, end, rest = (int(value) for value in found.groups())
    assert end + rest == len(pdf)
    assert set(pdf[start + 1 : end - 1]) == {ord("0")}
    signed = cms.CMSAttributes.load(attributes, strict=True)
    message = next(a["values"][0].native for a in signed if a["type"].native == "message_digest")
    assert message == hashlib.sha256(pdf[:start] + pdf[end:]).digest()

    # With the two files above, what the fixtures of the pilot host's tests were made from
    # (apps/desktop/tests/SignPort.Core.Tests/pilot-binding.json).
    (tmp_path / "document.sha256").write_text(sha256_hex(document))
