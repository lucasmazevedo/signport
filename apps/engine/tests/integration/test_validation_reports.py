# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5b: validation reports, certificate services, encrypted persistence and key lifecycle.

Every test runs under ``no_network`` (no socket, DNS, default fetcher or trust fallback).
"""

import asyncio
import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import sqlite3
import threading
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from conftest import run
from cryptography import x509
from referencing import Registry
from support.engine import FakeClock, keyring, new_key, service
from support.pki import NOW, LabPki, make_end_entity
from support.reports import assert_p0, p0_registry, signed_pdf, strip_cms_certificates, validation_env
from support.revocation import crl, no_network

from signport_engine.crypto.envelope import EnvelopeKind, parse_envelope
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.persistence.repository import ValidationStatus
from signport_engine.service import PreparationService, validation_aad
from signport_engine.validation import checks as C
from signport_engine.validation.checks import CheckStatus, Decision
from signport_engine.validation.policy import RevocationEvidence
from signport_engine.validation.report import (
    COVERAGE_INCOMPLETE,
    EXPECTED_CERTIFICATE_MISMATCH,
    SIGNER_CERTIFICATE_EXTERNAL,
    TIMESTAMP_NOT_EVALUATED,
    ValidationReport,
    reported_field_names,
)
from signport_engine.validation.service import CertificateService, ValidationService, open_validation

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network


@pytest.fixture(scope="module")
def registry() -> Registry:
    return p0_registry()


@dataclasses.dataclass
class Ctx:
    env: dict[str, str]
    engine: PreparationService
    validation: ValidationService
    certificates: CertificateService
    clock: FakeClock


def make(tmp_path: Path, pki: LabPki, clock: FakeClock | None = None, **extra: str) -> Ctx:
    env = validation_env(tmp_path, pki, **extra)
    clock = clock or FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0))
    engine = service(env, clock=clock)
    vs, cs = open_validation(env, engine)
    return Ctx(env, engine, vs, cs, clock)


@pytest.fixture
def ctx(tmp_path: Path, pki: LabPki) -> Ctx:
    return make(tmp_path, pki)


def good(pki: LabPki) -> RevocationEvidence:
    return RevocationEvidence(crls=(crl(pki.root), crl(pki.intermediate)))


def validate(c: Ctx, pdf: bytes, **kw: Any) -> ValidationReport:
    return run(c.validation.validate_pdf(pdf, expected_sha256=sha256_hex(pdf), **kw))


@contextlib.contextmanager
def raw_db(c: Ctx) -> Generator[sqlite3.Connection]:
    conn = sqlite3.connect(Path(c.env["ENGINE_DATA_DIR"]) / "engine.sqlite3")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ results and P0 contracts


def test_valid_signature_report(ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    r = validate(ctx, signed, evidence=good(pki))
    assert (r.status, r.decision) == (ValidationStatus.COMPLETED, Decision.VALID)
    (s,) = r.signatures
    assert s.signer_certificate_sha256 == hashlib.sha256(pki.signer.der).hexdigest()
    assert {n: c.status for n, c in s.checks.items()} == {
        "integrity": CheckStatus.PASSED,
        "coverage": CheckStatus.PASSED,
        "chain": CheckStatus.PASSED,
        "validity_period": CheckStatus.PASSED,
        "revocation": CheckStatus.PASSED,
        "key_usage": CheckStatus.PASSED,
        "policy": CheckStatus.NOT_APPLICABLE,
        "timestamp": CheckStatus.NOT_APPLICABLE,
        "modifications": CheckStatus.PASSED,
    }
    p0 = r.to_p0()
    assert_p0(registry, "ValidationReport", p0)
    assert p0["trust_bundle_version"] == "2026.11.30-1"
    assert ctx.validation.get(r.validation_id) == r  # persisted, decrypted, consistent


def test_completed_is_not_valid_and_every_state_maps_to_p0(
    ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    revoked = RevocationEvidence(crls=(crl(pki.root), crl(pki.intermediate, (pki.signer.cert,))))
    cases = {
        "revoked": (signed, revoked, Decision.INVALID),
        "no_evidence": (signed, RevocationEvidence(), Decision.INDETERMINATE),
        "no_signatures": (pdf, good(pki), Decision.INVALID),  # D5
    }
    for name, (doc, evidence, decision) in cases.items():
        r = validate(ctx, doc, evidence=evidence)
        assert r.status is ValidationStatus.COMPLETED, name
        assert r.decision is decision, name
        assert_p0(registry, "ValidationReport", r.to_p0())
        assert ctx.validation.get(r.validation_id) == r
    unsigned = validate(ctx, pdf, evidence=good(pki))
    assert unsigned.signatures == ()
    assert "no-signatures" in unsigned.diagnostics


def test_invalid_evidence_is_never_reported_as_proven_revocation(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    forged = crl(pki.intermediate, (pki.signer.cert,), signer=pki.root)  # lists it, but not authentic
    r = validate(ctx, signed, evidence=RevocationEvidence(crls=(crl(pki.root), forged)))
    rev = r.signatures[0].checks["revocation"]
    assert (rev.status, rev.code) == (CheckStatus.INDETERMINATE, C.REVOCATION_EVIDENCE_INVALID)
    assert r.decision is Decision.INDETERMINATE


@pytest.mark.parametrize("failure", ["library", "timeout"])
def test_execution_failure_is_status_failed(
    tmp_path: Path, pki: LabPki, pdf: bytes, registry: Registry, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    import signport_engine.validation.service as vs_module
    from signport_engine.validation.certificate import ValidationExecutionError

    c = make(tmp_path, pki, ENGINE_VALIDATION_TIMEOUT_SECONDS="1")

    async def broken(*_a: object, **_k: object) -> list[object]:
        if failure == "timeout":
            await asyncio.sleep(5)
        raise ValidationExecutionError("simulated")

    monkeypatch.setattr(vs_module, "assess_pdf_signatures", broken)
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    r = validate(c, signed, evidence=good(pki))
    assert (r.status, r.decision, r.checked_at, r.signatures) == (ValidationStatus.FAILED, None, None, ())
    assert_p0(registry, "ValidationReport", r.to_p0())
    assert c.validation.get(r.validation_id) == r


def test_expected_policy_without_a_policy_attribute_fails(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    # E7c (plan §10.2): replaces the E5 POLICY_NOT_EVALUATED; a generic signature never satisfies
    # an expected ICP-Brasil policy.
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    r = validate(ctx, signed, evidence=good(pki), expected_policy="icpbr-pades-rb")
    pol = r.signatures[0].checks["policy"]
    assert (pol.status, pol.code) == (CheckStatus.FAILED, "POLICY_EXPECTED_ABSENT")
    assert r.decision is Decision.INVALID
    assert r.to_p0()["policy"] == "icpbr-pades-rb"
    with pytest.raises(EngineError) as err:
        validate(ctx, signed, expected_policy="other-policy")
    assert err.value.code is ErrorCode.VALIDATION_FAILED


def test_expected_certificate_mismatch_is_a_policy_failure_not_an_integrity_one(
    ctx: Ctx, pki: LabPki, pdf: bytes
) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    other = hashlib.sha256(pki.other_signer.der).hexdigest()
    r = validate(ctx, signed, evidence=good(pki), expected_certificate_sha256=other)
    s = r.signatures[0]
    assert (s.checks["policy"].status, s.checks["policy"].code) == (
        CheckStatus.FAILED,
        EXPECTED_CERTIFICATE_MISMATCH,
    )
    assert s.checks["integrity"].status is CheckStatus.PASSED  # D4
    assert r.decision is Decision.INVALID
    same = validate(
        ctx,
        signed,
        evidence=good(pki),
        expected_certificate_sha256=hashlib.sha256(pki.signer.der).hexdigest(),
    )
    assert same.decision is Decision.VALID


def test_request_errors_produce_no_report(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    with pytest.raises(EngineError) as err:
        run(ctx.validation.validate_pdf(signed, expected_sha256="0" * 64))
    assert err.value.code is ErrorCode.DOCUMENT_HASH_MISMATCH
    with pytest.raises(EngineError) as err:
        validate(ctx, b"%PDF-1.7 not really")
    assert err.value.code is ErrorCode.DOCUMENT_INVALID
    with raw_db(ctx) as conn:
        assert conn.execute("SELECT count(*) FROM validations").fetchone()[0] == 0


def test_engine_artifacts_are_validated_by_reference(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    from support.engine import DOCUMENT_VERSION_ID, sign_view

    view = run(
        ctx.engine.prepare(
            pdf,
            document_version_id=DOCUMENT_VERSION_ID,
            expected_document_sha256=sha256_hex(pdf),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
            policy="icpbr-pades-rb",
        )
    )
    from support.engine import ATTEMPT_ID

    done = run(
        ctx.engine.complete(
            view.record.preparation_id,
            attempt_id=ATTEMPT_ID,
            signature=sign_view(pki.signer, view),
            signature_algorithm="RSA_PKCS1_V1_5",
            certificate_sha256=view.record.certificate_sha256,
        )
    ).record
    assert done.artifact_ref
    assert done.artifact_sha256
    r = run(
        ctx.validation.validate_artifact(
            done.artifact_ref, expected_sha256=done.artifact_sha256, evidence=good(pki)
        )
    )
    assert r.decision is Decision.VALID
    read = ctx.engine.read_artifact(done.preparation_id)
    assert r.artifact_sha256 == hashlib.sha256(read).hexdigest() == done.artifact_sha256  # those bytes
    for ref, sha in ((done.artifact_ref, "0" * 64), ("artifacts/x/y.bin", done.artifact_sha256)):
        with pytest.raises(EngineError):
            run(ctx.validation.validate_artifact(ref, expected_sha256=sha))


def test_submitted_pdf_is_never_persisted(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    data = Path(ctx.env["ENGINE_DATA_DIR"])
    before = sorted(p.name for p in data.rglob("*") if p.is_file())
    validate(ctx, signed, evidence=good(pki))
    after = sorted(p.name for p in data.rglob("*") if p.is_file())
    assert before == after  # no blob, no temporary file: only the database changed
    blob = b"".join(p.read_bytes() for p in data.glob("engine.sqlite3*"))
    assert signed[:400] not in blob


def test_no_sensitive_data_in_clear(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    signer = make_end_entity(pki.intermediate, "TITULAR CONFIDENCIAL DE TESTE")
    signed = signed_pdf(pdf, signer, pki.chain_der)
    r = validate(ctx, signed, evidence=RevocationEvidence(crls=(crl(pki.root), crl(pki.intermediate))))
    blob = b"".join(p.read_bytes() for p in Path(ctx.env["ENGINE_DATA_DIR"]).glob("engine.sqlite3*"))
    for secret in (
        b"TITULAR CONFIDENCIAL",
        signer.der,
        r.signatures[0].field_name.encode(),
        r.signatures[0].signer_certificate_sha256.encode(),
    ):
        assert secret not in blob


# ------------------------------------------ D14: names and missing signer certificates


def test_reported_field_names_are_deterministic_and_unique() -> None:
    names = ["Sig1", "bad\x00name", "x" * 300, "Sig1", "field-2-" + "0" * 12]
    first = reported_field_names(names)
    assert first == reported_field_names(names)  # deterministic
    assert first[0] == "Sig1"
    assert first[4] == names[4]
    assert len(set(first)) == len(first)  # no collisions, duplicates disambiguated
    assert all(n.isprintable() and 1 <= len(n) <= 200 for n in first)


def test_cms_without_signer_certificate(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    bare = strip_cms_certificates(signed_pdf(pdf, pki.signer, pki.chain_der))
    with pytest.raises(EngineError) as err:  # never invent a fingerprint, never drop the signature
        validate(ctx, bare, evidence=good(pki))
    assert err.value.code is ErrorCode.DOCUMENT_INVALID
    r = validate(ctx, bare, evidence=good(pki), extra_certificates=(pki.signer.der, pki.intermediate.der))
    s = r.signatures[0]
    assert s.signer_certificate_sha256 == hashlib.sha256(pki.signer.der).hexdigest()
    assert (s.checks["integrity"].status, s.checks["integrity"].code) == (
        CheckStatus.INDETERMINATE,
        SIGNER_CERTIFICATE_EXTERNAL,
    )
    assert r.decision is not Decision.VALID


def test_bytes_after_the_last_revision_are_uncovered(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """Bytes appended after the signed revision that do not form a revision (E6b, plan §6.2):
    pyHanko still reports ENTIRE_REVISION, but nothing covers them, so coverage fails. This
    replaced the pre-E6 result (modifications indeterminate / MODIFICATIONS_NOT_EVALUATED)."""
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    r = validate(ctx, signed + b"\n1 0 obj\n<< >>\nendobj\n", evidence=good(pki))
    s = r.signatures[0]
    assert (s.checks["coverage"].status, s.checks["coverage"].code) == (
        CheckStatus.FAILED,
        COVERAGE_INCOMPLETE,
    )
    assert s.checks["modifications"].status is CheckStatus.INDETERMINATE
    assert r.decision is Decision.INVALID


# ------------------------------------------------------------------ certificate services


def test_certificate_inspection_and_validation(ctx: Ctx, pki: LabPki, registry: Registry) -> None:
    info = ctx.certificates.inspect(pki.signer.der)
    assert_p0(registry, "CertificateInfo", info)
    assert info["key_usage"] == ["digitalSignature", "nonRepudiation"]
    assert "icp_brasil_holder_cpf" not in info  # pending E7: never emitted
    ok = run(ctx.certificates.validate(pki.signer.der, [pki.intermediate.der], evidence=good(pki)))
    assert_p0(registry, "CertificateValidation", ok)
    assert ok["decision"] == "valid"
    rogue_chain = [pki.intermediate.der, pki.root.der]  # a client-supplied root is ignored, not trusted
    none = run(ctx.certificates.validate(pki.signer.der, rogue_chain))
    assert none["decision"] == "indeterminate"
    with pytest.raises(EngineError) as err:
        ctx.certificates.inspect(b"\x30\x00")
    assert err.value.code is ErrorCode.CERTIFICATE_INVALID


def test_display_text_is_sanitised(ctx: Ctx, pki: LabPki, registry: Registry) -> None:
    odd = make_end_entity(pki.intermediate, "NOME\x01COM\x7fCONTROLE")
    info = ctx.certificates.inspect(odd.der)
    assert_p0(registry, "CertificateInfo", info)


# ------------------------------------------------------------------ persistence integrity


@pytest.mark.parametrize(
    "tamper",
    [
        "UPDATE validations SET decision = 'valid' WHERE decision = 'indeterminate'",
        "UPDATE validations SET status = 'failed', decision = NULL",
        "UPDATE validations SET artifact_sha256 = '" + "1" * 64 + "'",
        "UPDATE validations SET created_at = '2020-01-01T00:00:00Z'",
        "UPDATE validations SET report_envelope = "
        "CAST(substr(report_envelope, 1, length(report_envelope) - 1) || x'00' AS BLOB)",
    ],
)
def test_tampered_rows_and_envelopes_fail_closed(ctx: Ctx, pki: LabPki, pdf: bytes, tamper: str) -> None:
    r = validate(ctx, signed_pdf(pdf, pki.signer, pki.chain_der))  # indeterminate (no evidence)
    with raw_db(ctx) as conn:
        assert conn.execute(tamper).rowcount == 1
    with pytest.raises(EngineError) as err:
        ctx.validation.get(r.validation_id)
    assert err.value.code is ErrorCode.INTERNAL_ERROR


def test_reports_cannot_be_swapped_between_validations_or_installations(
    ctx: Ctx, pki: LabPki, pdf: bytes
) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    a, b = validate(ctx, signed), validate(ctx, signed, evidence=good(pki))
    with raw_db(ctx) as conn:
        env_a = conn.execute(
            "SELECT report_envelope FROM validations WHERE validation_id = ?", (a.validation_id,)
        ).fetchone()[0]
        conn.execute(
            "UPDATE validations SET report_envelope = ? WHERE validation_id = ?", (env_a, b.validation_id)
        )
    with pytest.raises(EngineError):
        ctx.validation.get(b.validation_id)  # row MAC covers the envelope hash
    row = ctx.engine.repository.get_validation(a.validation_id)
    assert row.report_envelope is not None
    other_install = validation_aad("01936f3c-0000-7000-8000-0000000000ff", row)
    with pytest.raises(StateIntegrityError):  # AAD binds the installation
        ctx.engine.cipher.open(EnvelopeKind.VALIDATION_REPORT, row.report_envelope, other_install)
    swapped_doc = validation_aad(
        ctx.env["ENGINE_INSTANCE_ID"], dataclasses.replace(row, artifact_sha256="2" * 64)
    )
    with pytest.raises(StateIntegrityError):  # and the document hash
        ctx.engine.cipher.open(EnvelopeKind.VALIDATION_REPORT, row.report_envelope, swapped_doc)
    with pytest.raises(StateIntegrityError):  # and the purpose (envelope kind)
        ctx.engine.cipher.open(
            EnvelopeKind.PREPARATION_STATE,
            row.report_envelope,
            validation_aad(ctx.env["ENGINE_INSTANCE_ID"], row),
        )


# ------------------------------------------------------------------ retention


def test_retention_removal_differs_from_unexpected_loss(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    c = make(
        tmp_path,
        pki,
        ENGINE_VALIDATION_RETENTION_SECONDS="3600",
        ENGINE_VALIDATION_TOMBSTONE_RETENTION_SECONDS="7200",
    )
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    kept, lost = validate(c, signed), validate(c, signed)
    with raw_db(c) as conn:  # unexpected loss: the envelope vanishes without a retention tombstone
        conn.execute(
            "UPDATE validations SET report_envelope = NULL, report_key_id = NULL, "
            "report_removed_at = '2026-01-01T00:00:00Z' WHERE validation_id = ?",
            (lost.validation_id,),
        )
    with pytest.raises(EngineError) as err:
        c.validation.get(lost.validation_id)
    assert err.value.code is ErrorCode.INTERNAL_ERROR  # MAC mismatch: not a retention removal
    with raw_db(c) as conn:
        conn.execute("DELETE FROM validations WHERE validation_id = ?", (lost.validation_id,))
    c.clock.advance(3601)
    stats = c.engine.cleanup()
    assert stats["validation_reports_removed"] == 1
    with pytest.raises(EngineError) as err:
        c.validation.get(kept.validation_id)
    assert err.value.code is ErrorCode.NOT_FOUND
    assert "retention" in err.value.message
    c.clock.advance(7201)
    assert c.engine.cleanup()["validations_purged"] == 1
    with pytest.raises(EngineError) as unknown:  # purged: now an unknown identifier
        c.validation.get(kept.validation_id)
    assert unknown.value.code is ErrorCode.NOT_FOUND
    assert "retention" not in unknown.value.message
    with raw_db(c) as conn:
        assert conn.execute("SELECT count(*) FROM validations").fetchone()[0] == 0


def test_validations_and_cleanup_run_concurrently(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    ids: list[str] = []
    errors: list[BaseException] = []
    stop = threading.Event()

    def cleanup_loop() -> None:
        while not stop.is_set():
            try:
                ctx.engine.cleanup()
            except BaseException as exc:  # noqa: BLE001 - collected for the assertion
                errors.append(exc)

    def worker() -> None:
        try:
            for _ in range(3):
                ids.append(validate(ctx, signed, evidence=good(pki)).validation_id)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    cleaner = threading.Thread(target=cleanup_loop)
    workers = [threading.Thread(target=worker) for _ in range(3)]
    cleaner.start()
    for w in workers:
        w.start()
    for w in workers:
        w.join(120)
    stop.set()
    cleaner.join(60)
    assert errors == []
    assert len(set(ids)) == 9
    assert all(ctx.validation.get(i).decision is Decision.VALID for i in ids)


# ------------------------------------------------------------------ key lifecycle


def _keyfile(path: Path, active: str, keys: dict[str, str]) -> str:
    path.write_text(json.dumps({"active_key_id": active, "keys": keys}))
    path.chmod(0o600)
    return str(path)


def _rotating(tmp_path: Path, pki: LabPki) -> tuple[dict[str, str], str, str]:
    k1, k2 = new_key(), new_key()
    env = validation_env(tmp_path, pki)
    del env["ENGINE_STATE_KEY"], env["ENGINE_STATE_KEY_ID"]
    return env, k1, k2


def test_rotation_rewrap_and_retirement_cover_reports(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, k1, k2 = _rotating(tmp_path, pki)
    old_env = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "a.json", "k1", {"k1": k1})}
    old = service(old_env)
    vs, _ = open_validation(old_env, old)
    reports = [run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf))) for _ in range(5)]
    new_env = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "b.json", "k2", {"k1": k1, "k2": k2})}
    rotated = service(new_env)
    with pytest.raises(ConfigurationError, match="still in use"):  # premature retirement refused
        rotated.retire_key("k1")
    assert rotated.rewrap(batch=2) == 5  # paged
    assert rotated.rewrap(batch=2) == 0  # idempotent
    assert rotated.key_ids_in_use() == {"k2"}
    rotated.retire_key("k1")
    only_new = service(env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "c.json", "k2", {"k2": k2})})
    vs2, _ = open_validation(env, only_new)
    for r in reports:
        row = only_new.repository.get_validation(r.validation_id)
        assert row.report_envelope is not None
        assert parse_envelope(row.report_envelope).key_id == "k2"
        assert vs2.get(r.validation_id) == r


def test_stale_process_cannot_persist_or_read_reports(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, k1, k2 = _rotating(tmp_path, pki)
    old_env = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "a.json", "k1", {"k1": k1})}
    old = service(old_env)
    vs, _ = open_validation(old_env, old)
    r = run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf)))
    service(env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "b.json", "k2", {"k1": k1, "k2": k2})})
    for action in (
        lambda: run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf))),
        lambda: vs.get(r.validation_id),
    ):
        with pytest.raises(EngineError) as err:
            action()
        assert err.value.code is ErrorCode.SERVICE_UNAVAILABLE


def test_restore_recovery_requires_a_key_never_used_for_reports(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env, k1, k2 = _rotating(tmp_path, pki)
    e1 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "a.json", "k1", {"k1": k1})}
    vs, _ = open_validation(e1, service(e1))
    run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf)))  # k1 used ONLY for a report
    with pytest.raises(ConfigurationError, match="never-used"):
        service(e1).recover_after_restore()
    e2 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "b.json", "k2", {"k1": k1, "k2": k2})}
    assert service(e2).recover_after_restore() == []
    assert keyring(e2).active_key_id == "k2"


def test_trust_bundle_is_mandatory_for_validation(tmp_path: Path, pki: LabPki) -> None:
    env = validation_env(tmp_path, pki)
    engine = service(env)
    with pytest.raises(ConfigurationError):
        open_validation({k: v for k, v in env.items() if not k.startswith("ENGINE_TRUST_BUNDLE")}, engine)
    _ = NOW, x509


def test_report_and_metadata_must_agree_even_with_a_valid_row_mac(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """Defence in depth: a row correctly authenticated by the Engine itself but carrying a report
    that disagrees with its metadata (e.g. a bug) is refused, never served."""
    from signport_engine.persistence.repository import ValidationRow

    r = validate(ctx, signed_pdf(pdf, pki.signer, pki.chain_der))  # indeterminate
    forged = dataclasses.replace(
        r, validation_id="01936f3c-0000-7000-8000-0000000000dd", decision=Decision.VALID
    )
    row = ValidationRow(
        forged.validation_id,
        forged.status,
        "indeterminate",
        forged.artifact_sha256,
        forged.created_at,
        None,
        None,
    )
    aad = validation_aad(ctx.env["ENGINE_INSTANCE_ID"], row)
    with ctx.engine.operation():
        sealed = ctx.engine.cipher.seal(EnvelopeKind.VALIDATION_REPORT, forged.encode(), aad)
        ctx.engine.repository.create_validation(
            dataclasses.replace(row, report_envelope=sealed, report_key_id=ctx.engine.cipher.active_key_id)
        )
    with pytest.raises(EngineError) as err:
        ctx.validation.get(forged.validation_id)
    assert err.value.code is ErrorCode.INTERNAL_ERROR


def test_reports_use_their_own_hkdf_purpose_and_nonce_counter(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    with raw_db(ctx) as conn:
        before = dict(conn.execute("SELECT purpose, next_counter FROM nonce_counters").fetchall())
    validate(ctx, signed_pdf(pdf, pki.signer, pki.chain_der))
    with raw_db(ctx) as conn:
        after = dict(conn.execute("SELECT purpose, next_counter FROM nonce_counters").fetchall())
    assert after["validation-report"] > before["validation-report"]
    assert (after["state"], after["artifact"]) == (before["state"], before["artifact"])


def test_genuine_older_envelope_cannot_replace_the_current_one(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    """After a rewrap, putting back the pre-rewrap envelope (authentic, same AAD, old key still
    configured) is detected: the row MAC covers the envelope hash."""
    env, k1, k2 = _rotating(tmp_path, pki)
    e1 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "a.json", "k1", {"k1": k1})}
    vs, _ = open_validation(e1, service(e1))
    r = run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf)))
    data = Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
    with contextlib.closing(sqlite3.connect(data)) as conn:
        old_envelope = conn.execute("SELECT report_envelope FROM validations").fetchone()[0]
    e12 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "b.json", "k2", {"k1": k1, "k2": k2})}
    rotated = service(e12)
    assert rotated.rewrap() == 1
    with contextlib.closing(sqlite3.connect(data)) as conn:
        conn.execute("UPDATE validations SET report_envelope = ?", (old_envelope,))
        conn.commit()
    vs12, _ = open_validation(e12, rotated)
    with pytest.raises(EngineError) as err:
        vs12.get(r.validation_id)
    assert err.value.code is ErrorCode.INTERNAL_ERROR


def test_retention_tombstones_are_rewrapped_so_old_keys_can_retire(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env, k1, k2 = _rotating(tmp_path, pki)
    clock = FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0))
    e1 = env | {
        "ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "a.json", "k1", {"k1": k1}),
        "ENGINE_VALIDATION_RETENTION_SECONDS": "60",
    }
    old = service(e1, clock=clock)
    vs, _ = open_validation(e1, old)
    r = run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf)))
    clock.advance(61)
    assert old.cleanup()["validation_reports_removed"] == 1  # tombstone: no envelope, MAC with k1
    e12 = e1 | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "b.json", "k2", {"k1": k1, "k2": k2})}
    rotated = service(e12, clock=clock)
    with pytest.raises(ConfigurationError, match="still in use"):
        rotated.retire_key("k1")  # the tombstone's MAC still depends on k1
    assert rotated.rewrap() == 1
    assert rotated.key_ids_in_use() == {"k2"}
    rotated.retire_key("k1")
    vs2, _ = open_validation(e12, rotated)
    with pytest.raises(EngineError) as err:
        vs2.get(r.validation_id)
    assert err.value.code is ErrorCode.NOT_FOUND  # still a verifiable retention tombstone


def test_rewrap_and_key_maintenance_never_restart_retention(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, k1, k2 = _rotating(tmp_path, pki)
    k3 = new_key()
    clock = FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0))
    day = 86400
    e1 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "a.json", "k1", {"k1": k1})}
    vs, _ = open_validation(e1, service(e1, clock=clock))
    r = run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf)))
    clock.advance(6 * day)
    e2 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "b.json", "k2", {"k1": k1, "k2": k2})}
    rotated = service(e2, clock=clock)
    assert rotated.rewrap() == 1  # re-sealed at day 6...
    clock.advance(day + 1)
    assert rotated.cleanup()["validation_reports_removed"] == 1  # ...yet removed 7 days after creation
    clock.advance(29 * day)
    e3 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "c.json", "k3", {"k2": k2, "k3": k3})}
    again = service(e3, clock=clock)
    assert again.rewrap() == 1  # tombstone re-authenticated at day 36...
    assert again.cleanup()["validations_purged"] == 0
    clock.advance(day + 1)  # strictly more than 30 days after the removal
    assert again.cleanup()["validations_purged"] == 1  # ...yet purged 30 days after the removal
    vs3, _ = open_validation(e3, again)
    with pytest.raises(EngineError) as err:
        vs3.get(r.validation_id)
    assert err.value.code is ErrorCode.NOT_FOUND


# ------------------------------------------------------------------ semantics confirmed in the E5b review


def test_timestamps_are_reported_but_never_trusted(
    ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    from support.reports import timestamped_pdfs

    sig_ts, doc_ts = timestamped_pdfs(pdf, pki)
    r = validate(ctx, sig_ts, evidence=good(pki))
    ts = r.signatures[0].checks["timestamp"]
    assert (ts.status, ts.code) == (CheckStatus.INDETERMINATE, TIMESTAMP_NOT_EVALUATED)
    assert r.decision is Decision.INDETERMINATE  # never approved on the strength of a timestamp
    assert r.checked_at == ctx.clock.now()  # the instant is the validation time, not the token's
    d = validate(ctx, doc_ts, evidence=good(pki))
    assert d.status is ValidationStatus.COMPLETED  # a document timestamp no longer breaks the run
    assert [s.checks["timestamp"].code for s in d.signatures] == [
        TIMESTAMP_NOT_EVALUATED,
        TIMESTAMP_NOT_EVALUATED,
    ]
    assert d.decision is Decision.INDETERMINATE
    assert_p0(registry, "ValidationReport", d.to_p0())


def test_without_expected_policy_a_generic_cryptographic_evaluation_can_be_valid(
    ctx: Ctx, pki: LabPki, pdf: bytes
) -> None:
    r = validate(ctx, signed_pdf(pdf, pki.signer, pki.chain_der), evidence=good(pki))
    assert r.signatures[0].checks["policy"].status is CheckStatus.NOT_APPLICABLE
    assert r.decision is Decision.VALID


def test_external_signature_with_unknown_policy_keeps_independent_crypto_result(
    ctx: Ctx, pki: LabPki, pdf: bytes
) -> None:
    from pyhanko.sign.ades.api import CAdESSignedAttrSpec
    from pyhanko.sign.ades.cades_asn1 import SignaturePolicyIdentifier
    from support.signed_pdfs import pyhanko_sign

    policy = SignaturePolicyIdentifier(
        name="signature_policy_id",
        value={
            "sig_policy_id": "2.999.987.1",
            "sig_policy_hash": {"digest_algorithm": {"algorithm": "sha256"}, "digest": bytes(32)},
        },
    )
    signed = pyhanko_sign(
        pdf,
        pki.signer,
        (pki.intermediate,),
        "External",
        signed_attributes=CAdESSignedAttrSpec(signature_policy_identifier=policy),
    )
    # E7C-REV-03: declared but unknown policy → indeterminate; integrity and chain unaffected.
    report = validate(ctx, signed, evidence=good(pki))
    sig = report.signatures[0]
    assert (sig.checks["policy"].status, sig.checks["policy"].code) == (
        CheckStatus.INDETERMINATE,
        "POLICY_UNKNOWN",
    )
    assert sig.checks["integrity"].status is CheckStatus.PASSED
    assert sig.checks["chain"].status is CheckStatus.PASSED
    assert report.decision is Decision.INDETERMINATE
    report = validate(ctx, signed, evidence=good(pki), expected_policy="icpbr-pades-rb")
    pol = report.signatures[0].checks["policy"]
    assert (pol.status, pol.code) == (CheckStatus.FAILED, "POLICY_UNEXPECTED")
    assert report.decision is Decision.INVALID


def test_historical_reports_keep_their_original_context(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    from support.revocation import write_bundle

    c = make(tmp_path, pki)
    evidence = good(pki)
    r = validate(
        c,
        signed_pdf(pdf, pki.signer, pki.chain_der),
        evidence=evidence,
        expected_certificate_sha256=hashlib.sha256(pki.signer.der).hexdigest(),
    )
    assert r.context is not None
    assert r.context.evidence_sha256 == tuple(sorted(hashlib.sha256(e).hexdigest() for e in evidence.crls))
    assert (r.context.profile, r.context.revocation_source) == ("synthetic", "offline")
    newer = tmp_path / "trust-2"
    digest = write_bundle(newer, [pki.root], version="2026.12.01-1")
    vs2, _ = open_validation(
        c.env | {"ENGINE_TRUST_BUNDLE_DIR": str(newer), "ENGINE_TRUST_BUNDLE_SHA256": digest}, c.engine
    )
    old = vs2.get(r.validation_id)  # read through a service configured with ANOTHER bundle
    assert old.trust_bundle_version == "2026.11.30-1"
    assert old.context == r.context
    assert "context" not in json.dumps(old.to_p0())


def test_nested_operations_do_not_deadlock(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    from signport_engine.locking import MaintenanceLock

    r = validate(ctx, signed_pdf(pdf, pki.signer, pki.chain_der))
    other = MaintenanceLock(Path(ctx.env["ENGINE_DATA_DIR"]), timeout_seconds=1)
    with other.shared(), ctx.engine.operation():  # another holder AND an enclosing operation
        assert ctx.validation.get(r.validation_id) == r
        assert validate(ctx, signed_pdf(pdf, pki.signer, pki.chain_der)).status is ValidationStatus.COMPLETED
    blocker = MaintenanceLock(Path(ctx.env["ENGINE_DATA_DIR"]), timeout_seconds=1)
    slow = make_service_with_timeout(ctx)
    with blocker.exclusive():  # maintenance in progress: bounded wait, then refused, no deadlock
        with pytest.raises(EngineError) as err:
            slow.get(r.validation_id)
        assert err.value.code is ErrorCode.SERVICE_UNAVAILABLE


def make_service_with_timeout(ctx: Ctx) -> ValidationService:
    env = ctx.env | {"ENGINE_LOCK_TIMEOUT_MS": "200"}
    engine = service(env, clock=ctx.clock)
    return open_validation(env, engine)[0]


def test_reads_during_retention_cleanup_are_consistent(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    c = make(tmp_path, pki, ENGINE_VALIDATION_RETENTION_SECONDS="0")
    ids = [validate(c, signed_pdf(pdf, pki.signer, pki.chain_der)).validation_id for _ in range(6)]
    c.clock.advance(1)
    outcomes: list[str] = []
    errors: list[BaseException] = []

    def reader() -> None:
        for _ in range(20):
            for vid in ids:
                try:
                    c.validation.get(vid)
                    outcomes.append("report")
                except EngineError as exc:
                    outcomes.append(f"{exc.code}:{'retention' in exc.message}")
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

    readers = [threading.Thread(target=reader) for _ in range(3)]
    for t in readers:
        t.start()
    c.engine.cleanup()
    for t in readers:
        t.join(60)
    assert errors == []
    assert set(outcomes) <= {"report", "NOT_FOUND:True"}  # never an integrity error mid-cleanup


def test_restore_recovery_preserves_reports(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, k1, k2 = _rotating(tmp_path, pki)
    e1 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "a.json", "k1", {"k1": k1})}
    vs, _ = open_validation(e1, service(e1))
    r = run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf)))
    e2 = env | {"ENGINE_STATE_KEY_FILE": _keyfile(tmp_path / "b.json", "k2", {"k1": k1, "k2": k2})}
    restored = service(e2)
    restored.recover_after_restore()
    assert open_validation(e2, restored)[0].get(r.validation_id) == r
