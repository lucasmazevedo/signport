# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7b.2 — PAdES AD-RB generation through the interrupted flow (plan §15, §18, §21; ADR-0015).

Synthetic PKI, synthetic policy (OID in the private arc 2.999), synthetic LPA and bundle (support
/normative.py); no official artifact, no network. Independent checks use asn1crypto, cryptography
and the OpenSSL CLI, never the Engine's own verification code.
"""

import base64
import dataclasses
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from typing import Any, cast

import pytest
from asn1crypto import cms
from conftest import run
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import enumerate_sig_fields
from pyhanko.sign.validation.generic_cms import validate_sig_integrity
from support import normative
from support.engine import ATTEMPT_ID, CrashAt, FakeClock, SimulatedCrash, engine_env, service, sign_view
from support.forge import blob_store, forge_signed_pdf, load_prepared, open_state
from support.icp_policy import LpaItem, lpa_signer, sign_lpa, synthetic_lpa
from support.icp_policy import write_bundle as write_policy_bundle
from support.openssl import extract_last_signature, openssl_available, openssl_cms_verify
from support.pki import NOW, LabPki, make_end_entity
from support.revocation import crl, no_network
from support.signed_pdfs import pyhanko_sign

from signport_engine.cms.bindings import verify_signed_artifact
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.pdf.adrb import assemble_cms, prepare_adrb_signature
from signport_engine.pdf.byte_range import ByteRange
from signport_engine.pdf.external_signing import prepare_external_signature, sha256_hex
from signport_engine.pdf.policy_profile import (
    SHA256_NO_PARAMETERS_DER,
    SHA256_WITH_RSA_NULL_DER,
    check_cms_encoding,
    check_signature_dictionary,
    check_signed_attributes,
    expectation_for,
)
from signport_engine.persistence.repository import PreparationStatus
from signport_engine.policies.icp_brasil import basis as basis_mod
from signport_engine.policies.icp_brasil.basis import NormativeBasis
from signport_engine.policies.icp_brasil.registry import (
    REGISTRY,
    SIG_POLICY_ID_OID,
    expected_policy_attribute,
    generation_entry,
    registry_sha256,
)
from signport_engine.service import PreparationService, PreparationView
from signport_engine.state.model import SCHEMA_V2, decode_state_document

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network
OPENSSL = openssl_available()
DOC = "01936f3c-0000-7000-8000-0000000000b2"


def prepare(svc: PreparationService, pki: LabPki, pdf: bytes, **kw: Any) -> PreparationView:
    kwargs: dict[str, Any] = {
        "document_version_id": DOC,
        "expected_document_sha256": sha256_hex(pdf),
        "certificate_der": pki.signer.der,
        "chain_der": pki.chain_der,
        "policy": "icpbr-pades-rb",
    }
    kwargs.update(kw)
    return run(svc.prepare(pdf, **kwargs))


def complete(svc: PreparationService, view: PreparationView, sig: bytes) -> Any:
    return run(
        svc.complete(
            view.record.preparation_id,
            attempt_id=ATTEMPT_ID,
            signature=sig,
            signature_algorithm="RSA_PKCS1_V1_5",
            certificate_sha256=view.record.certificate_sha256,
        )
    )


def signed_pdf(tmp: Path, pki: LabPki, pdf: bytes) -> tuple[bytes, PreparationView, dict[str, str]]:
    env = engine_env(tmp / "engine")
    svc = service(env)
    view = prepare(svc, pki, pdf)
    result = complete(svc, view, sign_view(pki.signer, view))
    return svc.read_artifact(result.record.preparation_id), view, env


def _code(call: Any) -> ErrorCode:
    with pytest.raises(EngineError) as exc:
        call()
    return exc.value.code


def _sig_dict(pdf: bytes, field: str) -> generic.DictionaryObject:
    reader = PdfFileReader(BytesIO(pdf), strict=True)
    value = next(v for n, v, _ in enumerate_sig_fields(reader, filled_status=None) if n == field)
    assert value is not None
    return cast(generic.DictionaryObject, value.get_object())


# ------------------------------------------------------------------------- positive (T-G, T-X)
def test_adrb_signature_is_generated_with_every_mandated_element(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    signed, view, _ = signed_pdf(tmp_path, pki, pdf)
    entry = synthetic_policy_environment.entry
    extracted = extract_last_signature(signed)
    info = cms.ContentInfo.load(extracted.cms_der, strict=True)
    sd = cast(Any, info["content"])
    si = sd["signer_infos"][0]
    attrs = si["signed_attrs"]
    oids = [a["type"].dotted for a in attrs]
    # T-G01..T-G04: detached id-data; the four mandated attributes, no signingTime
    assert sd["encap_content_info"]["content"].native is None
    assert sorted(oids) == sorted(
        ["1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.16.2.47", SIG_POLICY_ID_OID]
    )
    assert "1.2.840.113549.1.9.5" not in oids
    assert all(len(a["values"]) == 1 for a in attrs)
    values = {a["type"].dotted: a["values"][0] for a in attrs}
    assert values["1.2.840.113549.1.9.3"].native == "data"
    assert values["1.2.840.113549.1.9.4"].native == hashlib.sha256(extracted.signed_content).digest()
    scv2 = values["1.2.840.113549.1.9.16.2.47"]
    ess = scv2["certs"][0]
    assert ess["cert_hash"].native == hashlib.sha256(pki.signer.der).digest()
    assert b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01" not in ess.dump()  # default SHA-256 omitted
    # T-G05..T-G10: sigPolicyId from the registry, INTERNAL hash, no parameters, one spuri
    policy_attr = next(a for a in attrs if a["type"].dotted == SIG_POLICY_ID_OID)
    assert policy_attr.dump() == expected_policy_attribute(entry)
    spid = policy_attr["values"][0].chosen
    assert spid["sig_policy_id"].dotted == normative.POLICY_OID
    assert spid["sig_policy_hash"]["digest"].native.hex() == entry.internal_hash != entry.file_sha256
    assert spid["sig_policy_hash"]["digest_algorithm"].dump() == SHA256_NO_PARAMETERS_DER
    qualifiers = spid["sig_policy_qualifiers"]
    assert [(q["sig_policy_qualifier_id"].native, q["sig_qualifier"].native) for q in qualifiers] == [
        ("sp_uri", entry.url)
    ]
    der = attrs.untag().dump()
    assert cms.CMSAttributes.load(der).dump(force=True) == der  # T-G08: canonical DER
    # T-G14: AlgorithmIdentifier encodings (raw DER)
    assert [a.dump() for a in sd["digest_algorithms"]] == [SHA256_NO_PARAMETERS_DER]
    assert si["digest_algorithm"].dump() == SHA256_NO_PARAMETERS_DER
    assert si["signature_algorithm"].dump() == SHA256_WITH_RSA_NULL_DER
    assert si["unsigned_attrs"].native is None
    # T-X03: independent digest of the signed attributes and RSA verification
    digest = hashlib.sha256(der).digest()
    assert base64.b64encode(digest).decode() == view.signed_attributes_digest_b64
    public_key = cast(Any, pki.signer.cert.public_key())
    public_key.verify(si["signature"].native, digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    # T-G11/T-G12: dictionary
    sig = _sig_dict(signed, "SignPort-" + view.record.preparation_id.replace("-", ""))
    assert sig["/Type"] == "/Sig"
    assert sig["/Filter"] == "/PBAD_PAdES"
    assert sig["/SubFilter"] == "/PBAD.PAdES"
    assert "/M" in sig
    assert not any(k in sig for k in ("/Cert", "/R", "/Prop_AuthType", "/Reference"))
    # pyHanko reads it as an intact PAdES signature over the whole file
    reader = PdfFileReader(BytesIO(signed))
    embedded = reader.embedded_signatures[0]
    intact, valid = validate_sig_integrity(
        embedded.signer_info, embedded.signer_cert, "data", embedded.compute_digest()
    )
    assert intact
    assert valid


@pytest.mark.skipif(not OPENSSL, reason="OpenSSL CLI not available")
def test_openssl_verifies_the_adrb_signature_and_its_encoding(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    signed, _, _ = signed_pdf(tmp_path, pki, pdf)
    result = openssl_cms_verify(signed, pki.root.pem, tmp_path)
    assert result.returncode == 0, result.stderr  # T-X01: chain to the lab root, ByteRange content
    assert "Verification successful" in result.stderr
    parsed = subprocess.run(
        ["openssl", "asn1parse", "-inform", "DER", "-in", str(tmp_path / "sig.der")],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    # T-X02: sha256 never followed by NULL; sha256WithRSAEncryption followed by NULL
    lines = parsed.splitlines()
    for n, line in enumerate(lines):
        if line.rstrip().endswith(":sha256"):
            assert "NULL" not in lines[n + 1], lines[n : n + 2]
        if line.rstrip().endswith(":sha256WithRSAEncryption") and "signatureAlgorithm" not in line:
            assert "NULL" in lines[n + 1] or "OBJECT" in lines[n + 1]
    assert ":1.2.840.113549.1.9.16.2.15" in parsed or "id-smime-aa-ets-sigPolicyId" in parsed


def test_state_v2_records_the_normative_binding(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    env = engine_env(tmp_path / "engine")
    svc = service(env)
    view = prepare(svc, pki, pdf)
    record = svc.get(view.record.preparation_id).record
    prepared = load_prepared(env, record)
    decoded = decode_state_document(open_state(env, record), prepared.prepared_pdf)
    assert decoded.schema == SCHEMA_V2
    binding = decoded.policy
    assert binding is not None
    entry = synthetic_policy_environment.entry
    accepted = svc.repository.lpa_acceptance()
    assert accepted is not None
    assert (binding.policy_id, binding.policy_internal_id, binding.policy_oid) == (
        "icpbr-pades-rb",
        entry.internal_id,
        entry.oid,
    )
    assert (binding.policy_hash_hex, binding.policy_file_sha256) == (entry.internal_hash, entry.file_sha256)
    assert binding.policy_registry_sha256 == registry_sha256(synthetic_policy_environment.basis.registry)
    assert binding.lpa_sha256 == accepted.lpa_sha256


def test_official_registry_generates_adrb_1_3_only() -> None:
    entry = generation_entry("icpbr-pades-rb", REGISTRY)
    assert entry is not None
    assert (entry.version, entry.oid, entry.generation_enabled) == ("1.3", "2.16.76.1.7.1.11.1.3", True)
    assert (entry.pdf_filter, entry.pdf_subfilter) == ("PBAD_PAdES", "PBAD.PAdES")
    expectation = expectation_for(entry)
    assert (expectation.filter, expectation.subfilter) == ("/PBAD_PAdES", "/PBAD.PAdES")


# ------------------------------------------------------------- refusals (T-N, R07: no fallback)
def test_unknown_policy_is_refused(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    svc = service(engine_env(tmp_path / "engine"))
    assert _code(lambda: prepare(svc, pki, pdf, policy="pades-b")) is ErrorCode.UNSUPPORTED_POLICY


def test_no_policy_bundle_refuses_instead_of_falling_back(
    tmp_path: Path, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(normative, "ACTIVE", None)
    env = engine_env(tmp_path / "engine")
    svc = service(env)
    with pytest.raises(EngineError) as exc:
        prepare(svc, pki, pdf)
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE
    assert "POLICY_BUNDLE_NOT_PROVISIONED" in exc.value.message
    assert not blob_store(env).all_blobs()  # nothing written, no generic preparation


def test_lpa_not_accepted_refuses(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    svc = service(engine_env(tmp_path / "engine"), accept=False)
    with pytest.raises(EngineError) as exc:
        prepare(svc, pki, pdf)
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE
    assert "LPA_NOT_ACCEPTED" in exc.value.message


def test_expired_lpa_refuses_preparation(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)
    late = FakeClock(NOW + dt.timedelta(days=61))
    with pytest.raises(EngineError) as exc:
        prepare(service(env, clock=late), pki, pdf)
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE
    assert "LPA_EXPIRED" in exc.value.message


def test_disabled_generation_refuses(
    tmp_path: Path,
    pki: LabPki,
    pdf: bytes,
    monkeypatch: pytest.MonkeyPatch,
    synthetic_policy_environment: normative.SyntheticNormative,
) -> None:
    svc = service(engine_env(tmp_path / "engine"))
    disabled = tuple(
        dataclasses.replace(p, generation_enabled=False) for p in synthetic_policy_environment.basis.registry
    )
    monkeypatch.setattr(
        basis_mod, "_ACTIVE", dataclasses.replace(synthetic_policy_environment.basis, registry=disabled)
    )
    with pytest.raises(EngineError) as exc:
        prepare(svc, pki, pdf)
    assert exc.value.code is ErrorCode.UNSUPPORTED_POLICY
    assert "POLICY_GENERATION_DISABLED" in exc.value.message


@pytest.mark.parametrize("variant", ["no-digital-signature", "expired", "small-key"])
def test_signer_certificate_profile_is_checked_before_signing(
    tmp_path: Path, pki: LabPki, pdf: bytes, variant: str
) -> None:
    signer = {
        "no-digital-signature": lambda: make_end_entity(pki.intermediate, digital_signature=False),
        "expired": lambda: make_end_entity(
            pki.intermediate, not_before=NOW - dt.timedelta(days=30), not_after=NOW - dt.timedelta(days=1)
        ),
        "small-key": lambda: make_end_entity(pki.intermediate, bits=1024),
    }[variant]()
    svc = service(engine_env(tmp_path / "engine"))
    with pytest.raises(EngineError) as exc:
        prepare(svc, pki, pdf, certificate_der=signer.der)
    assert exc.value.code in (ErrorCode.CERTIFICATE_INVALID, ErrorCode.UNSUPPORTED_ALGORITHM)


def _revoking_bundle(tmp: Path, pki: LabPki, env: normative.SyntheticNormative) -> dict[str, str]:
    """A newer synthetic LPA that revokes the synthetic policy one hour ago."""
    lpa = synthetic_lpa(
        [
            LpaItem(
                normative.POLICY_OID,
                normative.PERIOD,
                hashlib.sha256(env.pa).hexdigest(),
                revoked_at=NOW - dt.timedelta(hours=1),
            )
        ],
        NOW + dt.timedelta(days=70),
    )
    this, nxt = NOW - dt.timedelta(days=30), NOW + dt.timedelta(days=365)
    digest = write_policy_bundle(
        tmp / "revoking",
        lpa=lpa,
        signature=sign_lpa(lpa, lpa_signer(pki.intermediate)),
        policies=[env.pa],
        certificates=[pki.intermediate.der],
        crls=[
            crl(pki.root, this_update=this, next_update=nxt),
            crl(pki.intermediate, this_update=this, next_update=nxt),
        ],
    )
    return {"ENGINE_POLICY_BUNDLE_DIR": str(tmp / "revoking"), "ENGINE_POLICY_BUNDLE_SHA256": digest}


def test_policy_revoked_between_preparation_and_completion_refuses_without_transition(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    env = engine_env(tmp_path / "engine")
    view = prepare(service(env), pki, pdf)
    revoking = env | _revoking_bundle(tmp_path, pki, synthetic_policy_environment)
    updated = service(revoking)
    run(updated.accept_policy_lpa())  # the operator accepts the newer LPA (revocation)
    assert updated.repository.lpa_acceptance().sequence == 2  # type: ignore[union-attr]
    before = updated.get(view.record.preparation_id).record
    with pytest.raises(EngineError) as exc:
        complete(updated, view, sign_view(pki.signer, view))
    assert exc.value.code is ErrorCode.UNSUPPORTED_POLICY
    assert "POLICY_REVOKED" in exc.value.message
    after = updated.get(view.record.preparation_id).record
    assert (after.status, after.state_version) == (before.status, before.state_version)
    assert updated.cancel(view.record.preparation_id).status is PreparationStatus.CANCELLED
    # a process still provisioned with the older LPA cannot finish it either (outdated)
    with pytest.raises(EngineError) as stale:
        prepare(service(env), pki, pdf)
    assert stale.value.code is ErrorCode.SERVICE_UNAVAILABLE


def test_revoking_update_cannot_interleave_with_publication(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    env = engine_env(tmp_path / "engine", ENGINE_LOCK_TIMEOUT_MS="0")
    view = prepare(service(env), pki, pdf)
    revoking = env | _revoking_bundle(tmp_path, pki, synthetic_policy_environment)
    worker = """
import asyncio, json, sys
from support.normative import install_from_env
from signport_engine.errors import EngineError
from signport_engine.service import open_engine
env = json.load(sys.stdin)
install_from_env(env)
operator = open_engine(env)
try:
    asyncio.run(operator.accept_policy_lpa())
except EngineError as exc:
    print(exc.code.value)
else:
    print("accepted")
"""

    def update() -> str:
        result = subprocess.run(
            [sys.executable, "-c", worker],
            env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)},
            input=json.dumps(revoking),
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return result.stdout.strip()

    attempts = []

    class Probe:
        def hit(self, name: str) -> None:
            if name in ("before_artifact_write", "after_artifact_write"):
                attempts.append((name, update()))

    svc = service(env, faults=Probe())
    sig = sign_view(pki.signer, view)
    result = complete(svc, view, sig)
    assert attempts == [
        ("before_artifact_write", ErrorCode.SERVICE_UNAVAILABLE.value),
        ("after_artifact_write", ErrorCode.SERVICE_UNAVAILABLE.value),
    ]
    assert update() == "accepted"
    # A completed operation retains its result even under the later revoking LPA.
    operator = service(revoking)
    assert complete(operator, view, sig) == result
    assert operator.read_artifact(view.record.preparation_id)


def test_lpa_expiring_during_assembly_blocks_artifact_write(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env = engine_env(tmp_path / "engine")
    clock = FakeClock(NOW + dt.timedelta(days=60, seconds=-1))
    view = prepare(service(env, clock=clock), pki, pdf)

    class Advance:
        def hit(self, name: str) -> None:
            if name == "before_artifact_write":
                clock.advance(2)

    svc = service(env, clock=clock, faults=Advance())
    assert _code(lambda: complete(svc, view, sign_view(pki.signer, view))) is ErrorCode.SERVICE_UNAVAILABLE
    assert not any(ref.startswith("artifacts/") for ref in blob_store(env).all_blobs())


def test_revocation_after_durable_publication_allows_only_reconciliation(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """E7B2-R04, matrix F: the artifact was durably published under a publication authorization,
    then the process died and a revoking LPA was accepted. Recovery reconciles exactly that
    artifact (no new signature, no normative re-decision); a NEW completion is refused."""
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view = prepare(service(env, clock=clock), pki, pdf)
    other = prepare(service(env, clock=clock), pki, pdf)
    sig = sign_view(pki.signer, view)
    with pytest.raises(SimulatedCrash):
        complete(service(env, clock=clock, faults=CrashAt("after_artifact_write")), view, sig)
    pid = view.record.preparation_id
    blobs = blob_store(env)
    published = [b for b in blobs.all_blobs() if b.startswith(f"artifacts/{pid}/")]
    clock.advance(61)
    revoking = env | _revoking_bundle(tmp_path, pki, synthetic_policy_environment)
    operator = service(revoking, clock=clock)
    run(operator.accept_policy_lpa())
    auth = operator.repository.publication_authorization(pid)
    assert auth is not None and auth.lpa_sequence == 1  # decided under the earlier LPA
    assert run(operator.recover_stale()) == [pid]
    record = operator.get(pid).record
    assert record.status is PreparationStatus.COMPLETED
    assert [record.artifact_ref] == published  # the exact durable artifact, nothing re-signed
    assert complete(operator, view, sig).record.artifact_sha256 == record.artifact_sha256  # J
    assert operator.read_artifact(pid)  # I
    with pytest.raises(EngineError) as exc:  # G: no new publication under the revoked policy
        complete(operator, other, sign_view(pki.signer, other))
    assert exc.value.code is ErrorCode.UNSUPPORTED_POLICY


def test_durable_artifact_survives_lpa_expiry_before_recovery(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    """E7B2-R04, matrix E (regression; the R04 review found it refused and later destroyed):
    the LPA expires between the durable publication and the recovery. The authorization decided
    while it was valid, so recovery reconciles the artifact within the E4 deadline."""
    env = engine_env(tmp_path / "engine")
    clock = FakeClock(NOW + dt.timedelta(days=60, seconds=-1))
    view = prepare(service(env, clock=clock), pki, pdf)
    pid = view.record.preparation_id
    with pytest.raises(SimulatedCrash):
        complete(
            service(env, clock=clock, faults=CrashAt("after_artifact_write")),
            view,
            sign_view(pki.signer, view),
        )
    blobs = blob_store(env)
    refs = [ref for ref in blobs.all_blobs() if ref.startswith(f"artifacts/{pid}/")]
    assert len(refs) == 1
    clock.advance(61)  # the LPA (nextUpdate = NOW + 60 days) has expired
    restarted = service(env, clock=clock)
    assert run(restarted.recover_stale()) == [pid]
    record = restarted.get(pid).record
    assert record.status is PreparationStatus.COMPLETED
    assert record.artifact_ref == refs[0]
    restarted.cleanup()
    assert refs[0] in blobs.all_blobs()  # never removed as an orphan


def test_recovery_adopts_a_verified_adrb_artifact(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view = prepare(service(env, clock=clock), pki, pdf)
    sig = sign_view(pki.signer, view)
    with pytest.raises(SimulatedCrash):
        complete(service(env, clock=clock, faults=CrashAt("after_artifact_write")), view, sig)
    clock.advance(61)
    svc = service(env, clock=clock)
    assert run(svc.recover_stale()) == [view.record.preparation_id]
    signed = svc.read_artifact(view.record.preparation_id)
    assert (
        _sig_dict(signed, "SignPort-" + view.record.preparation_id.replace("-", ""))["/SubFilter"]
        == "/PBAD.PAdES"
    )
    assert complete(svc, view, sig).record.status is PreparationStatus.COMPLETED  # idempotent retry


def test_artifact_with_null_digest_parameters_is_never_adopted(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """pyHanko's own CMS assembly writes NULL parameters: the AD-RB re-check refuses it (D-08)."""
    env = engine_env(tmp_path / "engine")
    svc = service(env)
    view = prepare(svc, pki, pdf)
    prepared = load_prepared(env, svc.get(view.record.preparation_id).record)
    forged = run(forge_signed_pdf(prepared, signature=sign_view(pki.signer, view), pyhanko_assembly=True))
    region = ByteRange(
        prepared.reserved_region_start, prepared.reserved_region_end, len(prepared.prepared_pdf)
    )
    with pytest.raises(StateIntegrityError, match="without parameters"):
        verify_signed_artifact(
            prepared,
            region,
            forged,
            expected_signature_sha256=None,
            expectation=expectation_for(synthetic_policy_environment.entry),
        )


# ------------------------------------------------------------------- incremental and mixed
def test_second_adrb_signature_over_an_adrb_document(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    first, _, env = signed_pdf(tmp_path, pki, pdf)
    svc = service(env)
    view = prepare(svc, pki, first, certificate_der=pki.other_signer.der)
    second = svc.read_artifact(complete(svc, view, sign_view(pki.other_signer, view)).record.preparation_id)
    assert second.startswith(first)  # previous revision byte-identical
    reader = PdfFileReader(BytesIO(second))
    assert len(reader.embedded_signatures) == 2
    for embedded in reader.embedded_signatures:
        intact, valid = validate_sig_integrity(
            embedded.signer_info, embedded.signer_cert, "data", embedded.compute_digest()
        )
        assert intact
        assert valid
        assert embedded.sig_object["/SubFilter"] == "/PBAD.PAdES"


def test_adrb_after_a_generic_pades_signature(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    generic_signed = pyhanko_sign(pdf, pki.other_signer, (pki.intermediate, pki.root), "Generic1")
    svc = service(engine_env(tmp_path / "engine"))
    view = prepare(svc, pki, generic_signed)
    signed = svc.read_artifact(complete(svc, view, sign_view(pki.signer, view)).record.preparation_id)
    subfilters = [e.sig_object["/SubFilter"] for e in PdfFileReader(BytesIO(signed)).embedded_signatures]
    assert subfilters == ["/ETSI.CAdES.detached", "/PBAD.PAdES"]


def test_certified_document_still_refuses_before_the_embedder(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    from pyhanko.sign.fields import MDPPerm

    certified = pyhanko_sign(
        pdf, pki.other_signer, (pki.intermediate, pki.root), "Cert1", certify=True, docmdp=MDPPerm.NO_CHANGES
    )
    svc = service(engine_env(tmp_path / "engine"))
    assert _code(lambda: prepare(svc, pki, certified)) is ErrorCode.DOCUMENT_INVALID


def test_embedder_preparation_is_structurally_equivalent_to_the_e6_preparation(
    pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """Plan §11.4: same new field, AcroForm and prefix as the PdfSigner path, only /Filter,
    /SubFilter (and the reservation size) differ."""
    sha, cert, chain, name = sha256_hex(pdf), pki.signer.der, pki.chain_der, "SignPort-equivalence"
    generic_prep = run(
        prepare_external_signature(
            pdf, expected_document_sha256=sha, certificate_der=cert, chain_der=chain, field_name=name
        )
    )
    adrb_prep = run(
        prepare_adrb_signature(
            pdf,
            policy=synthetic_policy_environment.entry,
            signing_time=dt.datetime.now(dt.UTC),
            expected_document_sha256=sha,
            certificate_der=cert,
            chain_der=chain,
            field_name=name,
        )
    )
    readers = [PdfFileReader(BytesIO(p.prepared_pdf), strict=True) for p in (generic_prep, adrb_prep)]
    shapes: list[tuple[list[str], list[str], list[str]]] = []
    for prepared, reader in zip((generic_prep, adrb_prep), readers, strict=True):
        assert prepared.prepared_pdf.startswith(pdf)
        found = [(n, ref) for n, _, ref in enumerate_sig_fields(reader, filled_status=None)]
        assert [n for n, _ in found] == [name]
        field = cast(Any, found[0][1]).get_object()
        sig = field["/V"].get_object()
        shapes.append((sorted(field.keys()), sorted(sig.keys()), sorted(reader.root["/AcroForm"].keys())))
    assert shapes[0] == shapes[1]  # same field, signature dictionary members and AcroForm
    acro = [cast(Any, r.root["/AcroForm"]) for r in readers]
    assert acro[0].get("/SigFlags") == acro[1].get("/SigFlags")
    sigs = [_sig_dict(p.prepared_pdf, "SignPort-equivalence") for p in (generic_prep, adrb_prep)]
    assert (sigs[0]["/Filter"], sigs[0]["/SubFilter"]) == ("/Adobe.PPKLite", "/ETSI.CAdES.detached")
    assert (sigs[1]["/Filter"], sigs[1]["/SubFilter"]) == ("/PBAD_PAdES", "/PBAD.PAdES")


# ----------------------------------------------------------------- independent profile checks
def test_profile_checks_refuse_every_deviation(
    synthetic_policy_environment: normative.SyntheticNormative,
) -> None:
    expectation = expectation_for(synthetic_policy_environment.entry)
    good = generic.DictionaryObject(
        {
            generic.pdf_name("/Type"): generic.pdf_name("/Sig"),
            generic.pdf_name("/Filter"): generic.pdf_name("/PBAD_PAdES"),
            generic.pdf_name("/SubFilter"): generic.pdf_name("/PBAD.PAdES"),
            generic.pdf_name("/M"): generic.pdf_string("D:20261202000000Z"),
        }
    )
    check_signature_dictionary(good, expectation)
    for key, value in (
        ("/Filter", generic.pdf_name("/Adobe.PPKLite")),
        ("/SubFilter", generic.pdf_name("/ETSI.CAdES.detached")),
        ("/SubFilter", generic.pdf_name("/PBAD.PAdES ")),
        ("/Cert", generic.pdf_string("x")),
        ("/R", generic.NumberObject(1)),
        ("/Prop_AuthType", generic.pdf_name("/PIN")),
    ):
        bad = generic.DictionaryObject(dict(good))
        bad[generic.pdf_name(key)] = value
        with pytest.raises(ValueError, match="signature dictionary"):
            check_signature_dictionary(bad, expectation)
    missing_m = generic.DictionaryObject({k: v for k, v in good.items() if k != "/M"})
    with pytest.raises(ValueError, match="/M"):
        check_signature_dictionary(missing_m, expectation)


def test_signed_attribute_and_cms_checks_refuse_deviations(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    env = engine_env(tmp_path / "engine")
    svc = service(env)
    view = prepare(svc, pki, pdf)
    prepared = load_prepared(env, svc.get(view.record.preparation_id).record)
    expectation = expectation_for(synthetic_policy_environment.entry)
    check_signed_attributes(prepared.signed_attrs_der, expectation)
    attrs = list(cms.CMSAttributes.load(prepared.signed_attrs_der))
    without_policy = cms.CMSAttributes([a for a in attrs if a["type"].dotted != SIG_POLICY_ID_OID]).dump(
        force=True
    )
    with_time = cms.CMSAttributes(
        [*attrs, cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": NOW})]})]
    ).dump(force=True)
    file_hash = dataclasses.replace(
        synthetic_policy_environment.entry, internal_hash=synthetic_policy_environment.entry.file_sha256
    )
    wrong_hash = dataclasses.replace(expectation, policy_attribute=expected_policy_attribute(file_hash))
    for der, exp in (
        (without_policy, expectation),
        (with_time, expectation),
        (prepared.signed_attrs_der, wrong_hash),
    ):
        with pytest.raises(ValueError, match=r"attribute|sigPolicyId"):
            check_signed_attributes(der, exp)
    signature = sign_view(pki.signer, view)
    good = assemble_cms(prepared.signed_attrs_der, signature, prepared.certificate_der, prepared.chain_der)
    check_cms_encoding(good, prepared.signed_attrs_der, signature)
    assert (
        assemble_cms(prepared.signed_attrs_der, signature, prepared.certificate_der, prepared.chain_der)
        == good
    )
    with pytest.raises(ValueError, match="differs from the verified"):
        check_cms_encoding(good, prepared.signed_attrs_der, bytes(len(signature)))


def test_basis_is_never_read_from_the_environment(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    """A bundle signed by the synthetic signer is refused under the official basis, whatever the
    environment says (R04): there is no switch for identity or anchors."""
    env = engine_env(tmp_path / "engine")
    service(env, accept=False)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(basis_mod, "_ACTIVE", basis_mod.OFFICIAL_BASIS)
        with pytest.raises(ConfigurationError, match="unknown to the registry"):  # official registry
            service(env | {"ENGINE_LPA_SIGNER_CNPJ": "11222333000181"})
    assert isinstance(basis_mod.OFFICIAL_BASIS, NormativeBasis)


def test_preparation_post_condition_refuses_an_unexpected_dictionary_entry(
    tmp_path: Path, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the embedder ever wrote an entry the policy forbids, preparation fails closed."""
    from pyhanko.sign.signers.pdf_byterange import SignatureObject

    from signport_engine.pdf import adrb

    class WithCert(SignatureObject):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self[generic.pdf_name("/Cert")] = generic.pdf_string("x")

    monkeypatch.setattr(adrb, "SignatureObject", WithCert)
    svc = service(engine_env(tmp_path / "engine"))
    assert _code(lambda: prepare(svc, pki, pdf)) is ErrorCode.INTERNAL_ERROR


def test_bindings_refuse_a_generic_dictionary_under_the_policy_profile(
    pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    from signport_engine.cms.bindings import verify_preparation_bindings

    generic_prep = run(
        prepare_external_signature(
            pdf,
            expected_document_sha256=sha256_hex(pdf),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
        )
    )
    with pytest.raises(StateIntegrityError, match="/Filter or /SubFilter"):
        verify_preparation_bindings(
            generic_prep,
            persisted_certificate_sha256=generic_prep.certificate_sha256,
            persisted_prepared_pdf_sha256=generic_prep.prepared_pdf_sha256,
            persisted_digest_algorithm="SHA-256",
            persisted_signature_algorithm="RSA_PKCS1_V1_5",
            requested_certificate_sha256=generic_prep.certificate_sha256,
            requested_signature_algorithm="RSA_PKCS1_V1_5",
            requested_digest_algorithm="SHA-256",
            expectation=expectation_for(synthetic_policy_environment.entry),
        )


def test_each_cms_algorithm_identifier_is_checked_separately(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    from asn1crypto import algos

    env = engine_env(tmp_path / "engine")
    svc = service(env)
    view = prepare(svc, pki, pdf)
    prepared = load_prepared(env, svc.get(view.record.preparation_id).record)
    signature = sign_view(pki.signer, view)
    good = assemble_cms(prepared.signed_attrs_der, signature, prepared.certificate_der, prepared.chain_der)
    for path, message in (
        ("digest_algorithms", "SignedData"),
        ("digest_algorithm", "SignerInfo.digestAlgorithm"),
    ):
        info = cms.ContentInfo.load(good)
        target: Any = info["content"]
        if path == "digest_algorithms":
            target["digest_algorithms"] = [algos.DigestAlgorithm({"algorithm": "sha256"})]
        else:
            target["signer_infos"][0]["digest_algorithm"] = algos.DigestAlgorithm({"algorithm": "sha256"})
        with pytest.raises(ValueError, match=message):
            check_cms_encoding(info.dump(force=True), prepared.signed_attrs_der, signature)


def test_preparation_bound_to_an_lpa_newer_than_the_accepted_one_fails_closed(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """Coordinated rollback of the catalog AND the provisioned configuration (accepted risk,
    ADR-0015) is partially detected: a preparation bound to the later LPA refuses to finish."""
    import contextlib
    import sqlite3

    env = engine_env(tmp_path / "engine")
    service(env)  # accepts the session LPA (nextUpdate + 60 days)
    db = Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
    with contextlib.closing(sqlite3.connect(db)) as conn:
        earlier = conn.execute("SELECT value FROM engine_meta WHERE key = 'key_catalog'").fetchone()[0]
        checkpoint = conn.execute(
            "SELECT value FROM engine_meta WHERE key = 'normative_checkpoint'"
        ).fetchone()[0]
    lpa = synthetic_lpa(
        [
            LpaItem(
                normative.POLICY_OID,
                normative.PERIOD,
                hashlib.sha256(synthetic_policy_environment.pa).hexdigest(),
            )
        ],
        NOW + dt.timedelta(days=70),
    )
    this, nxt = NOW - dt.timedelta(days=30), NOW + dt.timedelta(days=365)
    digest = write_policy_bundle(
        tmp_path / "newer",
        lpa=lpa,
        signature=sign_lpa(lpa, lpa_signer(pki.intermediate)),
        policies=[synthetic_policy_environment.pa],
        certificates=[pki.intermediate.der],
        crls=[
            crl(pki.root, this_update=this, next_update=nxt),
            crl(pki.intermediate, this_update=this, next_update=nxt),
        ],
    )
    newer_env = env | {
        "ENGINE_POLICY_BUNDLE_DIR": str(tmp_path / "newer"),
        "ENGINE_POLICY_BUNDLE_SHA256": digest,
    }
    newer = service(newer_env)
    run(newer.accept_policy_lpa())
    view = prepare(newer, pki, pdf)  # bound to the newer LPA
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:  # catalog alone: refused (R02)
        conn.execute("UPDATE engine_meta SET value = ? WHERE key = 'key_catalog'", (earlier,))
    with pytest.raises(StateIntegrityError):
        service(env)
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:  # catalog AND checkpoint: coordinated
        conn.execute("UPDATE engine_meta SET value = ? WHERE key = 'normative_checkpoint'", (checkpoint,))
    rolled_back = service(env)  # older configuration, older catalog: the context is "available"
    with pytest.raises(EngineError) as exc:
        complete(rolled_back, view, sign_view(pki.signer, view))
    assert exc.value.code is ErrorCode.INTERNAL_ERROR
    assert rolled_back.get(view.record.preparation_id).record.status is PreparationStatus.PREPARED
