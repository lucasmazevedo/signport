# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7b.1 — ICP-Brasil policy foundation (ADR-0015): registry, artifacts, provisioning, LPA
authentication, monotonic acceptance, normative context, preparation state v2 and legacy states.

Synthetic PKI, policies and LPAs only (support/icp_policy.py); no official artifact, no network.
"""

import contextlib
import dataclasses
import datetime as dt
import hashlib
import inspect
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest
from conftest import run
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID
from support import normative
from support.engine import (
    SimulatedCrash,
    engine_env,
    new_key,
    repository,
    service,
)
from support.icp_policy import (
    SYNTHETIC_CNPJ,
    LpaItem,
    attach_lpa,
    ber_detached,
    gentime,
    lpa_signer,
    octet,
    oid,
    pdf_entries,
    reissue_with_extensions,
    seq,
    sign_lpa,
    synthetic_lpa,
    synthetic_pa,
    synthetic_registry_entry,
    tlv,
    utf8,
    write_bundle,
)
from support.pki import NOW, LabPki, make_intermediate, make_root
from support.revocation import crl, no_network, trust_store

from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.locking import MaintenanceLock
from signport_engine.pdf.external_signing import PreparedSignature, sha256_hex
from signport_engine.policies.icp_brasil import basis as basis_mod
from signport_engine.policies.icp_brasil.acceptance import LpaAcceptance
from signport_engine.policies.icp_brasil.artifacts import (
    ArtifactError,
    check_lpa_against_registry,
    parse_lpa,
    parse_policy_artifact,
    verify_policy_artifact,
)
from signport_engine.policies.icp_brasil.basis import OFFICIAL_BASIS, NormativeBasis
from signport_engine.policies.icp_brasil.binding import binding_for, check_state_policy
from signport_engine.policies.icp_brasil.bundle import PolicyBundle, load_policy_bundle
from signport_engine.policies.icp_brasil.lpa import ITI_CNPJ, LpaStatus, authenticate_lpa
from signport_engine.policies.icp_brasil.lpa_cms import (
    MAX_CMS_BYTES,
    AttachedCmsError,
    detach_attached_cms,
    normalize_detached_cms,
    require_definite_lengths,
)
from signport_engine.policies.icp_brasil.registry import (
    REGISTRY,
    ROOT_V5,
    ROOT_V12,
    RegistryError,
    SignaturePolicy,
    Support,
    by_internal_id,
    by_oid,
    check_registry,
    expected_policy_attribute,
    generation_enabled,
    generation_entry,
    registry_sha256,
)
from signport_engine.policies.icp_brasil.state import (
    ContextStatus,
    PolicyContext,
    PolicyStateError,
    PolicyStatus,
    UpdateKind,
    accept_policy_bundle,
    classify_update,
    completion_refusal,
    evaluate_policy_context,
    generation_refusal,
    policy_status,
)
from signport_engine.state.model import (
    SCHEMA,
    SCHEMA_V2,
    PolicyBinding,
    decode_state,
    decode_state_document,
    encode_state,
)

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network

POLICY_OID = "2.999.7.1.11.1.3"
OTHER_OID = "2.999.7.1.11.1.4"
PERIOD = (NOW - dt.timedelta(days=30), NOW + dt.timedelta(days=3650))


# ------------------------------------------------------------------------------------ fixtures
@dataclasses.dataclass
class Lab:
    pki: LabPki
    root_sha: str
    signer: Any
    pa: bytes
    entry: SignaturePolicy
    registry: tuple[SignaturePolicy, ...]
    crls: tuple[bytes, ...]


@pytest.fixture(scope="module")
def lab(pki: LabPki) -> Lab:
    pa = synthetic_pa(POLICY_OID, PERIOD)
    root_sha = hashlib.sha256(pki.root.der).hexdigest()
    entry = synthetic_registry_entry(pa, POLICY_OID, PERIOD, (root_sha,))
    signer = lpa_signer(pki.intermediate)
    return Lab(
        pki, root_sha, signer, pa, entry, check_registry([entry]), (crl(pki.root), crl(pki.intermediate))
    )


def make_lpa(
    lab: Lab, *, next_update: dt.datetime | None = None, revoked: dt.datetime | None = None, **kw: Any
) -> bytes:
    item = LpaItem(POLICY_OID, PERIOD, hashlib.sha256(lab.pa).hexdigest(), revoked_at=revoked)
    return synthetic_lpa([item], next_update or NOW + dt.timedelta(days=60), **kw)


def bundle_dir(
    tmp: Path,
    lab: Lab,
    *,
    lpa: bytes | None = None,
    signature: bytes | None = None,
    signer: Any = None,
    crls: tuple[bytes, ...] | None = None,
    certificates: tuple[bytes, ...] | None = None,
    name: str = "bundle",
) -> tuple[Path, str]:
    lpa = lpa if lpa is not None else make_lpa(lab)
    signature = signature if signature is not None else sign_lpa(lpa, signer or lab.signer)
    directory = tmp / name
    digest = write_bundle(
        directory,
        lpa=lpa,
        signature=signature,
        policies=[lab.pa],
        certificates=certificates if certificates is not None else (lab.pki.intermediate.der,),
        crls=crls if crls is not None else lab.crls,
    )
    return directory, digest


def load(tmp: Path, lab: Lab, **kw: Any) -> PolicyBundle:
    directory, digest = bundle_dir(tmp, lab, **kw)
    return load_policy_bundle(directory, expected_manifest_sha256=digest, registry=lab.registry)


@pytest.fixture(autouse=True)
def synthetic_basis(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> NormativeBasis:
    """Tests only: the synthetic registry, signer identity and anchors replace the build's basis
    (a production process has no way to do this, E7B1-R04)."""
    synthetic = NormativeBasis(lab.registry, SYNTHETIC_CNPJ, (lab.root_sha,))
    monkeypatch.setattr(basis_mod, "_ACTIVE", synthetic)
    monkeypatch.setattr(normative, "ACTIVE", None)  # this module provisions its own bundles
    return synthetic


@pytest.fixture
def session_normative(
    monkeypatch: pytest.MonkeyPatch, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """The session's synthetic environment (service-level preparations need an accepted LPA)."""
    monkeypatch.setattr(basis_mod, "_ACTIVE", synthetic_policy_environment.basis)
    monkeypatch.setattr(normative, "ACTIVE", synthetic_policy_environment)


def use_basis(monkeypatch: pytest.MonkeyPatch, basis: NormativeBasis) -> None:
    monkeypatch.setattr(basis_mod, "_ACTIVE", basis)


def authenticate(bundle: PolicyBundle, lab: Lab, tmp: Path, *, now: dt.datetime = NOW) -> Any:
    return run(authenticate_lpa(bundle, trust=trust_store(tmp, [lab.pki.root]), now=now))


# ------------------------------------------------------------------------------------ registry
def test_registry_is_valid_immutable_and_hash_stable() -> None:
    assert check_registry(REGISTRY) == REGISTRY
    assert [p.version for p in REGISTRY] == ["1.0", "1.1", "1.2", "1.3"]
    assert registry_sha256() == registry_sha256(REGISTRY)
    generating = generation_entry("icpbr-pades-rb")
    assert generating is not None
    assert generating.version == "1.3"
    assert generating.oid == "2.16.76.1.7.1.11.1.3"
    assert generating.internal_hash == "23e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60"
    assert generating.file_sha256 == "23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd"
    assert (generating.pdf_filter, generating.pdf_subfilter) == ("PBAD_PAdES", "PBAD.PAdES")
    # E7b.2: only the AD-RB 1.3 entry generates; E7c: only it is evaluated normatively
    assert generation_enabled("icpbr-pades-rb")
    assert [p.version for p in REGISTRY if p.generation_enabled] == ["1.3"]
    assert [p.version for p in REGISTRY if Support.VALIDATION in p.support] == ["1.3"]
    assert generating.support == frozenset({Support.GENERATION, Support.VALIDATION})
    for p in REGISTRY:
        if p is not generating:
            assert p.support == frozenset({Support.RECOGNIZED})
            assert p.contract_id is None
    revoked = by_oid("2.16.76.1.7.1.11.1.2")
    assert revoked is not None
    assert revoked.pdf_filter == "PBAD_PAdES "
    with pytest.raises(dataclasses.FrozenInstanceError):
        generating.oid = "1.2.3"  # type: ignore[misc]


def _registry_variant(e: SignaturePolicy, name: str) -> list[SignaturePolicy]:
    replace = dataclasses.replace
    variants: dict[str, list[SignaturePolicy]] = {
        "duplicate-id": [e, e],
        "duplicate-oid": [e, replace(e, internal_id="other-1")],
        "same-hashes": [replace(e, internal_hash=e.file_sha256)],
        "short-hash": [replace(e, internal_hash="00")],
        "bad-oid": [replace(e, oid="1.2.x")],
        "sha384": [replace(e, hash_algorithm="2.16.840.1.101.3.4.2.2")],
        "no-anchors": [replace(e, trust_anchors=())],
        "reversed-period": [replace(e, signing_period=(e.signing_period[1], e.signing_period[0]))],
        "two-generators": [e, replace(e, internal_id="other-1", oid="2.999.1")],
        "recognized-with-profile": [replace(e, support=frozenset({Support.RECOGNIZED}), contract_id=None)],
        "generator-without-profile": [replace(e, generation_profile=None)],
        "recognized-and-validation": [
            replace(e, support=frozenset({Support.RECOGNIZED, Support.VALIDATION}))
        ],
        "policy-attribute-optional": [replace(e, mandatory_signed_attributes=())],
        "empty": [],
    }
    return variants[name]


@pytest.mark.parametrize(
    ("variant", "message"),
    [
        ("duplicate-id", "duplicate internal policy id"),
        ("duplicate-oid", "duplicate policy OID"),
        ("same-hashes", "must differ"),
        ("short-hash", "malformed policy hash"),
        ("bad-oid", "malformed policy identity"),
        ("sha384", "hash algorithm"),
        ("no-anchors", "trust anchors"),
        ("reversed-period", "period"),
        ("two-generators", "two generation entries"),
        ("recognized-with-profile", "generation fields on a non-generation entry"),
        ("generator-without-profile", "without contract id or profile"),
        ("recognized-and-validation", "recognized-only"),
        ("policy-attribute-optional", "not mandatory"),
        ("empty", "empty"),
    ],
)
def test_registry_inconsistencies_are_build_errors(lab: Lab, variant: str, message: str) -> None:
    with pytest.raises(RegistryError, match=message):
        check_registry(_registry_variant(lab.entry, variant))


def test_lookups_and_unknown_policies() -> None:
    assert by_oid("2.999.404") is None
    assert by_internal_id("nope") is None
    assert generation_entry("unknown") is None
    assert not generation_enabled("unknown")
    recognized = by_oid("2.16.76.1.7.1.11.1.1")
    assert recognized is not None
    ctx = PolicyContext(ContextStatus.AVAILABLE, "x", None, None, None)
    assert generation_refusal(None, ctx, NOW) == "POLICY_NOT_SUPPORTED_FOR_GENERATION"
    assert generation_refusal(recognized, ctx, NOW) == "POLICY_NOT_SUPPORTED_FOR_GENERATION"
    official = generation_entry("icpbr-pades-rb")
    assert official is not None
    assert generation_refusal(official, ctx, NOW) == "x"  # enabled: the context decides (no LPA here)
    disabled = dataclasses.replace(official, generation_enabled=False)
    assert generation_refusal(disabled, ctx, NOW) == "POLICY_GENERATION_DISABLED"


def test_expected_policy_attribute_matches_pyhanko_generation_and_uses_the_internal_hash() -> None:
    """Cross-check with an independent producer: pyHanko's CAdES provider (as spike S3)."""
    from asn1crypto import algos, cms, core
    from pyhanko.sign.ades.api import CAdESSignedAttrSpec
    from pyhanko.sign.ades.cades_asn1 import (
        SignaturePolicyId,
        SignaturePolicyIdentifier,
        SigPolicyQualifierInfo,
        SigPolicyQualifierInfos,
    )

    policy = generation_entry("icpbr-pades-rb")
    assert policy is not None
    spid = SignaturePolicyIdentifier(
        {
            "signature_policy_id": SignaturePolicyId(
                {
                    "sig_policy_id": policy.oid,
                    "sig_policy_hash": algos.DigestInfo(
                        {
                            "digest_algorithm": algos.DigestAlgorithm(
                                {"algorithm": "sha256", "parameters": None}
                            ),
                            "digest": bytes.fromhex(policy.internal_hash),
                        }
                    ),
                    "sig_policy_qualifiers": SigPolicyQualifierInfos(
                        [
                            SigPolicyQualifierInfo(
                                {
                                    "sig_policy_qualifier_id": "sp_uri",
                                    "sig_qualifier": core.IA5String(policy.url),
                                }
                            )
                        ]
                    ),
                }
            )
        }
    )
    providers = list(
        CAdESSignedAttrSpec(signature_policy_identifier=spid).prepare_providers(b"\x00" * 32, "sha256")
    )
    value = run(providers[0].build_attr_value())
    produced = cms.CMSAttribute({"type": "signature_policy_identifier", "values": [value]}).dump(force=True)
    expected = expected_policy_attribute(policy)
    assert expected == produced
    assert bytes.fromhex(policy.internal_hash) in expected
    assert bytes.fromhex(policy.file_sha256) not in expected
    assert bytes.fromhex("300b0609608648016503040201") in expected  # SHA-256 without parameters
    assert bytes.fromhex("300d06096086480165030402010500") not in expected  # never NULL here


# ----------------------------------------------------------------------------------- artifacts
def test_policy_artifact_parses_and_matches_the_registry(lab: Lab) -> None:
    art = verify_policy_artifact(lab.pa, lab.entry)
    assert art.oid == POLICY_OID
    assert art.internal_hash == lab.entry.internal_hash
    assert art.file_sha256 == lab.entry.file_sha256 != art.internal_hash
    assert dict(art.mandated_pdf_entries)["Filter"] == "PBAD_PAdES"


def test_embedded_policy_hash_must_match_the_recomputed_one() -> None:
    with pytest.raises(ArtifactError, match="embedded policy hash"):
        parse_policy_artifact(synthetic_pa(POLICY_OID, PERIOD, corrupt_hash=True))


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("file_sha256", "0" * 64, "file hash"),
        ("internal_hash", "1" * 64, "internal policy hash"),
        ("internal_hash", "FILE", "internal policy hash"),  # registry carrying the FILE hash there
        ("oid", OTHER_OID, "OID"),
        ("signing_period", (PERIOD[0], PERIOD[1] + dt.timedelta(1)), "period"),
        ("pdf_filter", "PBAD_PAdES ", "Filter"),
    ],
)
def test_policy_artifact_mismatches(lab: Lab, field: str, value: object, message: str) -> None:
    value = lab.entry.file_sha256 if value == "FILE" else value
    with pytest.raises(ArtifactError, match=message):
        verify_policy_artifact(lab.pa, dataclasses.replace(lab.entry, **{field: value}))


def test_trailing_space_dictionary_values_are_detected() -> None:
    """The defect that revoked AD-RB 1.2 (Nota Técnica ITI 16/2025) is caught against the registry."""
    pa = synthetic_pa(POLICY_OID, PERIOD, entries=pdf_entries("PBAD_PAdES ", "PBAD.PAdES "))
    entry = synthetic_registry_entry(pa, POLICY_OID, PERIOD, ("a" * 64,))
    with pytest.raises(ArtifactError, match="Filter"):
        verify_policy_artifact(pa, entry)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "size"),
        (b"\x30\x80\x00\x00", "indefinite"),
        (synthetic_pa(POLICY_OID, PERIOD) + b"\x00", "trailing"),
        (b"\x30\x81\x05" + b"\x00" * 5, "non-minimal"),
        (b"\x30" + b"\x83" + (70000).to_bytes(3, "big") + b"\x00" * 70000, "size"),
        (b"\x31\x00", "unexpected DER type"),
    ],
)
def test_policy_artifacts_must_be_strict_der(data: bytes, message: str) -> None:
    with pytest.raises(ArtifactError, match=message):
        parse_policy_artifact(data)


def test_mandated_entries_must_not_be_ambiguous() -> None:
    twice = seq(
        seq(utf8("Filter"), octet(utf8("PBAD_PAdES"))),
        seq(utf8("Filter"), octet(utf8("Adobe.PPKLite"))),
    )
    with pytest.raises(ArtifactError, match="duplicate PdfEntry"):
        parse_policy_artifact(synthetic_pa(POLICY_OID, PERIOD, entries=twice))
    # two br-ext-mandatedPdfSigDicEntries extensions with different content
    pa = synthetic_pa(POLICY_OID, PERIOD)
    marker = seq(oid("2.16.76.1.8.1"), octet(pdf_entries()))
    other = seq(oid("2.16.76.1.8.1"), octet(pdf_entries("Adobe.PPKLite", "ETSI.CAdES.detached")))
    with pytest.raises(ArtifactError, match="ambiguous"):
        parse_policy_artifact(rebuild_with_extensions(pa, marker, other))


def rebuild_with_extensions(pa: bytes, *extensions: bytes) -> bytes:
    period = (PERIOD[0], PERIOD[1])
    info = seq(
        oid(POLICY_OID),
        gentime(period[0]),
        tlv(0xA4, seq()),
        utf8("SYNTHETIC"),
        seq(seq(gentime(period[0]), gentime(period[1])), seq(tlv(0xA2, seq(*extensions)))),
    )
    digest = hashlib.sha256(seq(oid("2.16.840.1.101.3.4.2.1")) + info).digest()
    assert pa  # the base artifact only documents the shape
    return seq(seq(oid("2.16.840.1.101.3.4.2.1")), info, octet(digest))


def test_lpa_parsing_and_registry_agreement(lab: Lab) -> None:
    lpa = parse_lpa(make_lpa(lab))
    assert lpa.entry(POLICY_OID) is not None
    assert lpa.entry(OTHER_OID) is None
    check_lpa_against_registry(lpa, lab.registry)
    file_sha = hashlib.sha256(lab.pa).hexdigest()
    with pytest.raises(ArtifactError, match="twice"):
        parse_lpa(synthetic_lpa([LpaItem(POLICY_OID, PERIOD, file_sha)] * 2, NOW))
    wrong_digest = parse_lpa(synthetic_lpa([LpaItem(POLICY_OID, PERIOD, lab.entry.internal_hash)], NOW))
    with pytest.raises(ArtifactError, match="digest"):  # the LPA lists FILE hashes, never internal ones
        check_lpa_against_registry(wrong_digest, lab.registry)
    other_period = parse_lpa(synthetic_lpa([LpaItem(POLICY_OID, (PERIOD[0], NOW), file_sha)], NOW))
    with pytest.raises(ArtifactError, match="period"):
        check_lpa_against_registry(other_period, lab.registry)
    for version in (0, 1):  # DEFAULT v2(0) is never DER-encoded; no other version exists
        with pytest.raises(ArtifactError, match="version"):
            parse_lpa(synthetic_lpa([LpaItem(POLICY_OID, PERIOD, file_sha)], NOW, version=version))


# ------------------------------------------------------------------------------------ bundle
def test_bundle_loads_and_verifies_every_artifact(tmp_path: Path, lab: Lab) -> None:
    bundle = load(tmp_path, lab)
    assert bundle.lpa.entry(POLICY_OID) is not None
    assert [p.internal_id for p, _ in bundle.policies] == [lab.entry.internal_id]
    assert bundle.certificates == (lab.pki.intermediate.der,)
    assert bundle.crls == lab.crls


def test_bundle_rejects_inconsistencies(tmp_path: Path, lab: Lab) -> None:
    directory, digest = bundle_dir(tmp_path, lab)
    with pytest.raises(ConfigurationError, match="configured hash"):
        load_policy_bundle(directory, expected_manifest_sha256="0" * 64, registry=lab.registry)
    (directory / "extra.der").write_bytes(b"x")
    with pytest.raises(ConfigurationError, match="not listed"):
        load_policy_bundle(directory, expected_manifest_sha256=digest, registry=lab.registry)
    (directory / "extra.der").unlink()
    (directory / "PA_0.der").write_bytes(lab.pa + b"x")
    with pytest.raises(ConfigurationError, match="hash mismatch"):
        load_policy_bundle(directory, expected_manifest_sha256=digest, registry=lab.registry)
    with pytest.raises(ConfigurationError, match="absolute"):
        load_policy_bundle(Path("relative"), expected_manifest_sha256=digest, registry=lab.registry)


def _bundle_with_policies(
    tmp: Path, lab: Lab, policies: list[bytes], registry: tuple[SignaturePolicy, ...]
) -> None:
    lpa = make_lpa(lab)
    directory = tmp / "multi"
    digest = write_bundle(directory, lpa=lpa, signature=sign_lpa(lpa, lab.signer), policies=policies)
    load_policy_bundle(directory, expected_manifest_sha256=digest, registry=registry)


def test_bundle_refuses_unknown_duplicate_or_ambiguous_policies(tmp_path: Path, lab: Lab) -> None:
    unknown = synthetic_pa(OTHER_OID, PERIOD)
    with pytest.raises(ConfigurationError, match="unknown to the registry"):
        _bundle_with_policies(tmp_path / "a", lab, [unknown], lab.registry)
    with pytest.raises(ConfigurationError, match="same content"):
        _bundle_with_policies(tmp_path / "b", lab, [lab.pa, lab.pa], lab.registry)
    variant = synthetic_pa(POLICY_OID, PERIOD, entries=pdf_entries("PBAD_PAdES", "PBAD.PAdES "))
    with pytest.raises(ConfigurationError, match="two files for the same policy"):
        _bundle_with_policies(tmp_path / "c", lab, [lab.pa, variant], lab.registry)


def test_bundle_manifest_is_strict(tmp_path: Path, lab: Lab) -> None:
    bad: dict[str, object] = {
        "format": 1,
        "bundle_id": "x",
        "version": "1",
        "lpa": {"file": "a.der", "sha256": "0" * 64},
    }
    digest = write_bundle(tmp_path / "m", lpa=b"", signature=b"", policies=[], manifest=bad)
    with pytest.raises(ConfigurationError, match="unexpected or missing keys"):
        load_policy_bundle(tmp_path / "m", expected_manifest_sha256=digest)
    raw = b'{"format": 1, "format": 1}'
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "manifest.json").write_bytes(raw)
    with pytest.raises(ConfigurationError, match="duplicate key"):
        load_policy_bundle(tmp_path / "d", expected_manifest_sha256=hashlib.sha256(raw).hexdigest())


# ------------------------------------------------------------------------- LPA authentication
def test_valid_lpa_is_authenticated(tmp_path: Path, lab: Lab) -> None:
    result = authenticate(load(tmp_path, lab), lab, tmp_path)
    assert result.status is LpaStatus.AUTHENTICATED
    assert result.reason == "LPA_AUTHENTICATED"
    assert result.signer_certificate_sha256 == hashlib.sha256(lab.signer.der).hexdigest()


def test_default_identity_is_the_iti_cnpj(tmp_path: Path, lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    assert ITI_CNPJ == "04039532000193"
    assert NormativeBasis(REGISTRY, ITI_CNPJ, (ROOT_V5, ROOT_V12)) == OFFICIAL_BASIS
    bundle = load(tmp_path, lab)
    use_basis(monkeypatch, OFFICIAL_BASIS)
    result = run(authenticate_lpa(bundle, trust=trust_store(tmp_path, [lab.pki.root]), now=NOW))
    assert result.reason == "LPA_SIGNER_IDENTITY_MISMATCH"  # the synthetic signer is not the ITI


def test_identity_and_anchors_are_not_parameters_or_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """E7B1-R04: no public entry point accepts a substitute identity or anchor, and no environment
    variable is read for them (the basis is a constant of the build)."""
    for function in (authenticate_lpa, accept_policy_bundle, evaluate_policy_context):
        assert set(inspect.signature(function).parameters) <= {"store", "lock", "bundle", "trust", "now"}
    use_basis(monkeypatch, OFFICIAL_BASIS)
    assert basis_mod.current_basis() is OFFICIAL_BASIS  # read at call time, never cached
    sources = Path(basis_mod.__file__).parent
    for module in sources.glob("*.py"):
        text = module.read_text()
        assert "os.environ" not in text, module.name
        assert "getenv" not in text, module.name


def test_signature_over_other_content_or_tampered_signature(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    other = make_lpa(lab, next_update=NOW + dt.timedelta(days=61))
    mismatch = authenticate(
        load(tmp_path / "a", lab, lpa=lpa, signature=sign_lpa(other, lab.signer)), lab, tmp_path
    )
    assert (mismatch.status, mismatch.reason) == (LpaStatus.FAILED, "LPA_CONTENT_MISMATCH")
    sig = bytearray(sign_lpa(lpa, lab.signer))
    sig[-5] ^= 0xFF  # inside the RSA signature value
    tampered = authenticate(load(tmp_path / "b", lab, lpa=lpa, signature=bytes(sig)), lab, tmp_path)
    assert tampered.status is LpaStatus.FAILED
    assert tampered.reason == "LPA_SIGNATURE_INVALID"
    garbage = authenticate(
        load(tmp_path / "c", lab, lpa=lpa, signature=b"\x30\x03\x02\x01\x00"), lab, tmp_path
    )
    assert (garbage.status, garbage.reason) == (LpaStatus.FAILED, "LPA_SIGNATURE_MALFORMED")


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"cnpj": "99888777000166"}, "LPA_SIGNER_IDENTITY_MISMATCH"),
        # the expected CNPJ only in the Subject OU (the AR's CNPJ by DOC-ICP-04) is not an identity
        ({"cnpj": "99888777000166", "subject_ou_cnpj": SYNTHETIC_CNPJ}, "LPA_SIGNER_IDENTITY_MISMATCH"),
        ({"responsible": False}, "LPA_SIGNER_NOT_LEGAL_PERSON"),
        ({"digital_signature": False}, "LPA_SIGNER_ROLE_INVALID"),
        ({"eku": (ExtendedKeyUsageOID.SERVER_AUTH,)}, "LPA_SIGNER_EKU_INCOMPATIBLE"),
        ({"eku": (ExtendedKeyUsageOID.TIME_STAMPING,)}, "LPA_SIGNER_EKU_INCOMPATIBLE"),
        ({"eku": (x509.ObjectIdentifier("2.999.1"),)}, "LPA_SIGNER_EKU_INCOMPATIBLE"),  # unknown only
        ({"policy": "2.16.76.1.2.101.1"}, "LPA_SIGNER_ROLE_INVALID"),  # S1 (sigilo), not signature
        ({"ca": True}, "LPA_SIGNER_IS_CA"),
        ({"cert_sign": True}, "LPA_SIGNER_IS_CA"),
        ({"eku": None}, "LPA_AUTHENTICATED"),  # EKU absent: no restriction
        ({"eku": (ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,)}, "LPA_AUTHENTICATED"),
        ({"eku": (ExtendedKeyUsageOID.EMAIL_PROTECTION,)}, "LPA_AUTHENTICATED"),
        ({"eku": (ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH)}, "LPA_AUTHENTICATED"),
    ],
)
def test_signer_identity_and_role(tmp_path: Path, lab: Lab, kwargs: dict[str, Any], reason: str) -> None:
    signer = lpa_signer(lab.pki.intermediate, **kwargs)
    assert authenticate(load(tmp_path, lab, signer=signer), lab, tmp_path).reason == reason


def test_embedded_untrusted_chain_is_not_trusted(tmp_path: Path, lab: Lab) -> None:
    rogue_root = make_root("ROGUE ROOT - NOT TRUSTED")
    rogue_ca = make_intermediate(rogue_root, "ROGUE CA")
    signer = lpa_signer(rogue_ca)
    lpa = make_lpa(lab)
    signature = sign_lpa(lpa, signer, chain=(rogue_ca, rogue_root))  # roots embedded in the CMS
    bundle = load(
        tmp_path,
        lab,
        lpa=lpa,
        signature=signature,
        certificates=(rogue_ca.der,),
        crls=(crl(rogue_root), crl(rogue_ca)),
    )
    result = authenticate(bundle, lab, tmp_path)
    assert result.status is not LpaStatus.AUTHENTICATED
    assert "CHAIN" in result.reason


def test_two_different_certificates_matching_the_signer_are_ambiguous(tmp_path: Path, lab: Lab) -> None:
    """A second certificate with the signer's issuer and serial but another key: never guess."""
    from asn1crypto import cms
    from asn1crypto import x509 as asn1_x509
    from cryptography.hazmat.primitives import hashes as crypto_hashes

    lpa = make_lpa(lab)
    twin = (
        x509.CertificateBuilder()
        .subject_name(lab.signer.cert.subject)
        .issuer_name(lab.signer.cert.issuer)
        .public_key(lab.pki.other_signer.key.public_key())
        .serial_number(lab.signer.cert.serial_number)
        .not_valid_before(lab.signer.cert.not_valid_before_utc)
        .not_valid_after(lab.signer.cert.not_valid_after_utc)
        .sign(lab.pki.intermediate.key, crypto_hashes.SHA256())
    )
    info = cms.ContentInfo.load(sign_lpa(lpa, lab.signer))
    signed = info["content"]
    certs = list(signed["certificates"])
    certs.append(
        cms.CertificateChoices(
            {"certificate": asn1_x509.Certificate.load(twin.public_bytes(serialization.Encoding.DER))}
        )
    )
    signed["certificates"] = cms.CertificateSet(certs)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=info.dump(force=True)), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, "LPA_SIGNER_NOT_IDENTIFIED")


def test_anchor_outside_the_lpa_profile_is_not_used(
    tmp_path: Path, lab: Lab, monkeypatch: pytest.MonkeyPatch, synthetic_basis: NormativeBasis
) -> None:
    bundle = load(tmp_path, lab)
    use_basis(monkeypatch, dataclasses.replace(synthetic_basis, lpa_signer_anchors=("f" * 64,)))
    result = authenticate(bundle, lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.INDETERMINATE, "LPA_TRUST_UNAVAILABLE")


def test_revoked_signer_fails(tmp_path: Path, lab: Lab) -> None:
    crls = (crl(lab.pki.root), crl(lab.pki.intermediate, revoked=(lab.signer.cert,)))
    result = authenticate(load(tmp_path, lab, crls=crls), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, "LPA_SIGNER_REVOCATION_FAILED")


def test_missing_revocation_evidence_is_indeterminate_offline(tmp_path: Path, lab: Lab) -> None:
    result = authenticate(load(tmp_path, lab, crls=()), lab, tmp_path)
    assert result.status is LpaStatus.INDETERMINATE
    assert result.reason == "LPA_SIGNER_REVOCATION_INDETERMINATE"


def test_expired_signer_and_expired_lpa(tmp_path: Path, lab: Lab) -> None:
    expired = lpa_signer(lab.pki.intermediate, not_after=NOW - dt.timedelta(days=1))
    assert authenticate(load(tmp_path / "a", lab, signer=expired), lab, tmp_path).status is LpaStatus.FAILED
    bundle = load(tmp_path / "b", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(hours=1)))
    late = authenticate(bundle, lab, tmp_path, now=bundle.lpa.next_update + dt.timedelta(seconds=1))
    assert (late.status, late.reason) == (LpaStatus.FAILED, "LPA_EXPIRED")  # no tolerance
    on_time = authenticate(bundle, lab, tmp_path, now=bundle.lpa.next_update)
    assert on_time.authenticated


# ------------------------------------------------------------------------ acceptance and state
def _store(tmp: Path) -> Any:
    env = engine_env(tmp / "engine")
    service(env)  # initialize and migrate
    _ENVS[str(tmp)] = env
    return env, repository(env), MaintenanceLock(Path(env["ENGINE_DATA_DIR"]), timeout_seconds=1)


def accept(
    store: Any, lock: Any, bundle: PolicyBundle, lab: Lab, tmp: Path, *, now: dt.datetime = NOW
) -> LpaAcceptance:
    return run(accept_policy_bundle(store, lock, bundle, trust=trust_store(tmp, [lab.pki.root]), now=now))


def test_acceptance_is_monotonic_idempotent_and_authenticated(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    assert store.lpa_acceptance() is None
    first_bundle = load(tmp_path / "v1", lab)
    first = accept(store, lock, first_bundle, lab, tmp_path)
    assert first.sequence == 1
    assert first.lpa_sha256 == first_bundle.lpa.sha256
    assert first.registry_sha256 == registry_sha256(lab.registry)
    assert store.lpa_acceptance() == first
    assert accept(store, lock, first_bundle, lab, tmp_path) == first  # SAME: no write
    newer = load(tmp_path / "v2", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90)))
    second = accept(store, lock, newer, lab, tmp_path)
    assert second.sequence == 2
    assert store.lpa_acceptance() == second
    with pytest.raises(PolicyStateError, match="LPA_ROLLBACK_DETECTED"):
        accept(store, lock, first_bundle, lab, tmp_path)
    ambiguous = load(
        tmp_path / "v3",
        lab,
        lpa=make_lpa(
            lab,
            next_update=NOW + dt.timedelta(days=90),
        ),
    )
    # same nextUpdate, different bytes (other URI): never silently replaced
    ambiguous = load(
        tmp_path / "v3b",
        lab,
        lpa=synthetic_lpa(
            [
                LpaItem(
                    POLICY_OID, PERIOD, hashlib.sha256(lab.pa).hexdigest(), uri="http://other.invalid/pa.der"
                )
            ],
            NOW + dt.timedelta(days=90),
        ),
    )
    with pytest.raises(PolicyStateError, match="LPA_AMBIGUOUS_UPDATE"):
        accept(store, lock, ambiguous, lab, tmp_path)
    assert store.lpa_acceptance() == second


def test_unauthenticated_lpa_is_never_accepted(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    with pytest.raises(PolicyStateError, match="LPA_SIGNER_REVOCATION_INDETERMINATE"):
        accept(store, lock, load(tmp_path, lab, crls=()), lab, tmp_path)
    with pytest.raises(PolicyStateError, match="LPA_SIGNER_IDENTITY_MISMATCH"):
        accept(
            store,
            lock,
            load(tmp_path / "x", lab, signer=lpa_signer(lab.pki.intermediate, cnpj="99888777000166")),
            lab,
            tmp_path,
        )
    assert store.lpa_acceptance() is None


def _catalog(env: dict[str, str]) -> dict[str, Any]:
    with contextlib.closing(sqlite3.connect(Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3")) as conn:
        return json.loads(
            conn.execute("SELECT value FROM engine_meta WHERE key = 'key_catalog'").fetchone()[0]
        )


def _put_catalog(env: dict[str, str], stored: dict[str, Any] | str) -> None:
    raw = stored if isinstance(stored, str) else json.dumps(stored)
    with contextlib.closing(sqlite3.connect(Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3")) as conn, conn:
        conn.execute("UPDATE engine_meta SET value = ? WHERE key = 'key_catalog'", (raw,))


def test_acceptance_state_is_part_of_the_authenticated_catalog(tmp_path: Path, lab: Lab) -> None:
    """E7B1-R02: the accepted LPA lives inside the authenticated key catalog (format 4); editing,
    removing or nulling it without the key fails closed instead of resetting the history."""
    env, store, lock = _store(tmp_path)
    accepted = accept(store, lock, load(tmp_path, lab), lab, tmp_path)
    original = _catalog(env)
    assert original["doc"]["v"] == 4
    assert original["doc"]["l"]["n"] == accepted.sequence
    edits: list[tuple[str | None, Any]] = [
        ("u", "2099-01-01T00:00:00Z"),  # push nextUpdate forward
        (None, None),  # isolated removal of the LPA state (nulled)
        ("n", 7),
        ("", None),  # LPA member removed
    ]
    for member, value in edits:
        tampered = json.loads(json.dumps(original))
        if member is None:
            tampered["doc"]["l"] = None
        elif member == "":
            del tampered["doc"]["l"]
        else:
            tampered["doc"]["l"][member] = value
        _put_catalog(env, tampered)
        with pytest.raises(StateIntegrityError):
            store.lpa_acceptance()
        with pytest.raises(StateIntegrityError):  # the Engine does not even start
            service(env)
    _put_catalog(env, "{")
    with pytest.raises(StateIntegrityError, match="malformed"):
        store.lpa_acceptance()
    _put_catalog(env, original)
    assert store.lpa_acceptance() == accepted
    with contextlib.closing(sqlite3.connect(Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3")) as conn, conn:
        conn.execute("DELETE FROM engine_meta WHERE key = 'key_catalog'")
    with pytest.raises(StateIntegrityError, match="missing"):  # never a silent new history
        store.lpa_acceptance()


def test_prerelease_lpa_state_row_is_refused(tmp_path: Path) -> None:
    env, store, _ = _store(tmp_path)
    with contextlib.closing(sqlite3.connect(Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3")) as conn, conn:
        conn.execute("INSERT INTO engine_meta VALUES ('icp_lpa_acceptance', '{}')")
    with pytest.raises(StateIntegrityError, match="pre-release"):
        store.lpa_acceptance()


def test_earlier_authenticated_catalog_never_yields_an_older_usable_lpa(tmp_path: Path, lab: Lab) -> None:
    """E7B2-R02 (regression; E7B1-R02 documented it as a limitation): restoring in isolation an
    EARLIER authenticated catalog, whose key history and counter rows are still compatible, used
    to bring the accepted LPA sequence back. The normative checkpoint now refuses it (fail closed,
    never a silent reset); putting the current catalog back restores operation."""
    env, store, lock = _store(tmp_path)
    accept(store, lock, load(tmp_path / "a", lab), lab, tmp_path)
    earlier = _catalog(env)
    newer = load(tmp_path / "b", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90)))
    accepted = accept(store, lock, newer, lab, tmp_path)
    current = _catalog(env)
    _put_catalog(env, earlier)
    with pytest.raises(StateIntegrityError, match="checkpoint does not match"):
        store.lpa_acceptance()
    with pytest.raises(StateIntegrityError):  # the Engine does not start either
        service(env)
    with pytest.raises(StateIntegrityError):  # nor can the operator re-accept over it
        accept(store, lock, newer, lab, tmp_path)
    _put_catalog(env, current)
    assert store.lpa_acceptance() == accepted
    assert context(store, newer, lab, tmp_path).available


def test_acceptance_state_of_another_installation_is_refused(tmp_path: Path, lab: Lab) -> None:
    key = new_key()
    env = engine_env(tmp_path / "a", key=key)
    service(env)
    lock = MaintenanceLock(Path(env["ENGINE_DATA_DIR"]), timeout_seconds=1)
    accept(repository(env), lock, load(tmp_path / "b", lab), lab, tmp_path)
    other = engine_env(tmp_path / "c", key=key, ENGINE_INSTANCE_ID="01936f3c-0000-7000-8000-0000000000bb")
    service(other)
    _put_catalog(other, _catalog(env))
    # refused: the metadata subkeys are installation-bound (REV-02) and the catalog names its
    # installation; the registry rows of the other installation do not match either
    with pytest.raises(StateIntegrityError):
        repository(other).lpa_acceptance()


def test_keys_still_sealing_data_must_stay_configured_after_rotation(
    tmp_path: Path, pki: LabPki, pdf: bytes, session_normative: None
) -> None:
    """Closes a gap found while re-running the E3-E4 battery (N21, pre-existing): after a rotation
    without rewrap, removing the old key is refused even though the key catalog itself verifies."""
    keyfile = tmp_path / "keys.json"
    k1, k2 = new_key(), new_key()
    env = engine_env(tmp_path / "engine")
    env.pop("ENGINE_STATE_KEY", None)
    env.pop("ENGINE_STATE_KEY_ID", None)
    env["ENGINE_STATE_KEY_FILE"] = str(keyfile)

    def ring(active: str, keys: dict[str, str]) -> None:
        keyfile.write_text(json.dumps({"active_key_id": active, "keys": keys}))
        keyfile.chmod(0o600)

    ring("k1", {"k1": k1})
    _prepare_view(service(env), pki, pdf)  # state sealed with k1
    ring("k2", {"k1": k1, "k2": k2})
    service(env)  # registry and catalog now authenticated by k2; no rewrap
    ring("k2", {"k2": k2})
    with pytest.raises(ConfigurationError, match="missing from the keyring"):
        service(env)


def test_store_compare_and_set_and_monotonicity(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    first = accept(store, lock, load(tmp_path, lab), lab, tmp_path)
    concurrent = dataclasses.replace(first, sequence=1, next_update=first.next_update + dt.timedelta(days=1))
    with pytest.raises(EngineError) as exc:  # another writer already advanced the sequence
        store.store_lpa_acceptance(concurrent, expected_sequence=0)
    assert exc.value.code is ErrorCode.CONFLICT
    with pytest.raises(StateIntegrityError, match="advance by one"):
        store.store_lpa_acceptance(dataclasses.replace(first, sequence=3), expected_sequence=1)
    older = dataclasses.replace(first, sequence=2, next_update=first.next_update - dt.timedelta(days=1))
    with pytest.raises(StateIntegrityError, match="monotonic"):
        store.store_lpa_acceptance(older, expected_sequence=1)
    assert store.lpa_acceptance() == first


def test_concurrent_update_needs_the_exclusive_lock(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    holder = MaintenanceLock(Path(store_path(tmp_path)), timeout_seconds=0.2)
    with holder.shared(), pytest.raises(EngineError) as exc:
        accept(store, lock, load(tmp_path, lab), lab, tmp_path)
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE
    assert store.lpa_acceptance() is None


def store_path(tmp: Path) -> str:
    return str(tmp / "engine")


def engine_env_for(tmp: Path) -> dict[str, str]:
    """The environment ``_store`` created (same data directory and key)."""
    return _ENVS[str(tmp)]


_ENVS: dict[str, dict[str, str]] = {}


def test_crash_during_update_leaves_the_previous_state(
    tmp_path: Path, lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    from signport_engine.persistence.sqlite import SqlitePreparationRepository

    _, store, lock = _store(tmp_path)
    first = accept(store, lock, load(tmp_path / "a", lab), lab, tmp_path)
    real = SqlitePreparationRepository._write_catalog  # pyright: ignore[reportPrivateUsage]

    def crash(self: Any, *args: Any) -> None:
        real(self, *args)
        raise SimulatedCrash("after_write_before_commit")

    monkeypatch.setattr(SqlitePreparationRepository, "_write_catalog", crash)
    newer = load(tmp_path / "b", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90)))
    with pytest.raises(SimulatedCrash):
        accept(store, lock, newer, lab, tmp_path)
    assert store.lpa_acceptance() == first  # the transaction never committed


def test_classify_update() -> None:
    lpa = parse_lpa(synthetic_lpa([LpaItem(POLICY_OID, PERIOD, "a" * 64)], NOW))
    base = LpaAcceptance(1, lpa.sha256, NOW, "m", "s", "r", NOW)
    assert classify_update(None, lpa) is UpdateKind.FIRST
    assert classify_update(base, lpa) is UpdateKind.SAME
    assert (
        classify_update(dataclasses.replace(base, lpa_sha256="x", next_update=NOW - dt.timedelta(1)), lpa)
        is UpdateKind.NEWER
    )
    assert (
        classify_update(dataclasses.replace(base, lpa_sha256="x", next_update=NOW + dt.timedelta(1)), lpa)
        is UpdateKind.ROLLBACK
    )
    assert classify_update(dataclasses.replace(base, lpa_sha256="x"), lpa) is UpdateKind.AMBIGUOUS
    older = dataclasses.replace(base, lpa_sha256="x", next_update=NOW - dt.timedelta(1))
    # E7B1-R01: a later nextUpdate alone does not prove the order
    undone = dataclasses.replace(older, revocations=((POLICY_OID, NOW - dt.timedelta(2)),))
    assert classify_update(undone, lpa) is UpdateKind.CONTRADICTORY  # revocation undone
    revoked = parse_lpa(
        synthetic_lpa([LpaItem(POLICY_OID, PERIOD, "a" * 64, revoked_at=NOW - dt.timedelta(3))], NOW)
    )
    assert classify_update(undone, revoked) is UpdateKind.CONTRADICTORY  # revocation re-dated
    same_revocation = parse_lpa(
        synthetic_lpa([LpaItem(POLICY_OID, PERIOD, "a" * 64, revoked_at=NOW - dt.timedelta(2))], NOW)
    )
    assert classify_update(undone, same_revocation) is UpdateKind.NEWER
    dropped = dataclasses.replace(older, revocations=(("2.999.404", NOW - dt.timedelta(2)),))
    assert classify_update(dropped, lpa) is UpdateKind.NEWER  # a revoked entry may leave the list
    signed = dataclasses.replace(older, signed_at=NOW - dt.timedelta(hours=1))
    assert classify_update(signed, lpa, NOW - dt.timedelta(hours=2)) is UpdateKind.CONTRADICTORY
    assert classify_update(signed, lpa, NOW) is UpdateKind.NEWER
    assert classify_update(signed, lpa, None) is UpdateKind.NEWER  # nothing to compare


def context(store: Any, bundle: PolicyBundle | None, lab: Lab, tmp: Path, now: dt.datetime = NOW) -> Any:
    trust = trust_store(tmp, [lab.pki.root])
    return run(evaluate_policy_context(store, bundle, trust=trust, now=now))


def test_runtime_context_states(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    first = load(tmp_path / "a", lab)
    assert context(store, None, lab, tmp_path).status is ContextStatus.UNAVAILABLE
    assert context(store, first, lab, tmp_path).reason == "LPA_NOT_ACCEPTED"
    accept(store, lock, first, lab, tmp_path)
    available = context(store, first, lab, tmp_path)
    assert available.available
    assert available.lpa is first.lpa
    newer = load(tmp_path / "b", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90)))
    assert context(store, newer, lab, tmp_path).status is ContextStatus.NOT_ACCEPTED  # explicit update needed
    accept(store, lock, newer, lab, tmp_path)
    # a process still provisioned with the older LPA (stale process or restored config)
    assert context(store, first, lab, tmp_path).status is ContextStatus.OUTDATED
    late = context(store, newer, lab, tmp_path, now=newer.lpa.next_update + dt.timedelta(seconds=1))
    assert (late.status, late.reason) == (ContextStatus.NOT_AUTHENTICATED, "LPA_EXPIRED")


def test_policy_status_and_gates(tmp_path: Path, lab: Lab) -> None:
    file_sha = hashlib.sha256(lab.pa).hexdigest()
    revoked_at = NOW - dt.timedelta(days=1)
    lpa = parse_lpa(
        synthetic_lpa([LpaItem(POLICY_OID, PERIOD, file_sha, revoked_at=revoked_at)], NOW + dt.timedelta(30))
    )
    assert policy_status(lab.entry, lpa, NOW) is PolicyStatus.REVOKED
    assert policy_status(lab.entry, lpa, revoked_at - dt.timedelta(seconds=1)) is PolicyStatus.ACTIVE
    assert policy_status(lab.entry, lpa, PERIOD[0] - dt.timedelta(seconds=1)) is PolicyStatus.NOT_YET_VALID
    clean = parse_lpa(make_lpa(lab))
    assert policy_status(lab.entry, clean, PERIOD[1] + dt.timedelta(seconds=1)) is PolicyStatus.EXPIRED
    assert policy_status(dataclasses.replace(lab.entry, oid=OTHER_OID), clean, NOW) is PolicyStatus.NOT_LISTED
    _, store, lock = _store(tmp_path)
    bundle = load(tmp_path / "a", lab)
    accept(store, lock, bundle, lab, tmp_path)
    ctx = context(store, bundle, lab, tmp_path)
    assert generation_refusal(lab.entry, ctx, NOW) == "POLICY_GENERATION_DISABLED"
    enabled = dataclasses.replace(lab.entry, generation_enabled=True)
    assert generation_refusal(enabled, ctx, NOW) is None
    assert generation_refusal(enabled, ctx, PERIOD[1] + dt.timedelta(1)) == "POLICY_EXPIRED"
    assert completion_refusal(enabled, ctx, NOW) is None
    unavailable = context(store, None, lab, tmp_path)
    assert generation_refusal(enabled, unavailable, NOW) == unavailable.reason
    assert completion_refusal(enabled, unavailable, NOW) == unavailable.reason
    revoked_bundle = load(
        tmp_path / "b",
        lab,
        lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90), revoked=NOW - dt.timedelta(hours=1)),
    )
    accept(store, lock, revoked_bundle, lab, tmp_path)
    revoked_ctx = context(store, revoked_bundle, lab, tmp_path)
    assert completion_refusal(enabled, revoked_ctx, NOW) == "POLICY_REVOKED"


def test_a_different_accepted_lpa_does_not_invalidate_a_pending_binding(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    accept(store, lock, load(tmp_path / "a", lab), lab, tmp_path)
    newer = load(tmp_path / "b", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90)))
    accept(store, lock, newer, lab, tmp_path)
    enabled = dataclasses.replace(lab.entry, generation_enabled=True)
    assert completion_refusal(enabled, context(store, newer, lab, tmp_path), NOW) is None


def test_lpa_acceptance_follows_key_rotation(tmp_path: Path, lab: Lab) -> None:
    """E7B1-R02: rotation, rewrap, retirement, restart and a crash during the rotation keep the
    accepted LPA exactly; the catalog carries it and is re-authenticated by the active key."""
    from signport_engine.persistence.sqlite import SqlitePreparationRepository

    keyfile = tmp_path / "keys.json"
    k1, k2 = new_key(), new_key()
    keyfile.write_text(json.dumps({"active_key_id": "k1", "keys": {"k1": k1}}))
    keyfile.chmod(0o600)
    env = engine_env(tmp_path / "engine")
    env.pop("ENGINE_STATE_KEY", None)
    env.pop("ENGINE_STATE_KEY_ID", None)
    env["ENGINE_STATE_KEY_FILE"] = str(keyfile)
    service(env)
    lock = MaintenanceLock(Path(env["ENGINE_DATA_DIR"]), timeout_seconds=5)
    accepted = accept(repository(env), lock, load(tmp_path / "b", lab), lab, tmp_path)
    assert _catalog(env)["doc"]["k"] == "k1"
    keyfile.write_text(json.dumps({"active_key_id": "k2", "keys": {"k1": k1, "k2": k2}}))
    real = SqlitePreparationRepository._write_catalog  # pyright: ignore[reportPrivateUsage]

    def crash(self: Any, *args: Any) -> None:
        real(self, *args)
        raise SimulatedCrash("rotation_before_commit")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SqlitePreparationRepository, "_write_catalog", crash)
        with pytest.raises(SimulatedCrash):
            service(env)  # the rotation is one transaction: nothing changed
    keyfile.write_text(json.dumps({"active_key_id": "k1", "keys": {"k1": k1}}))
    assert repository(env).lpa_acceptance() == accepted
    assert _catalog(env)["doc"]["k"] == "k1"
    keyfile.write_text(json.dumps({"active_key_id": "k2", "keys": {"k1": k1, "k2": k2}}))
    rotated = service(env)
    assert _catalog(env)["doc"]["k"] == "k2"
    rotated.rewrap()
    rotated.retire_key("k1")
    keyfile.write_text(json.dumps({"active_key_id": "k2", "keys": {"k2": k2}}))
    service(env)  # restart after the rotation
    assert repository(env).lpa_acceptance() == accepted  # content and sequence unchanged
    newer = load(tmp_path / "c", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90)))
    assert accept(repository(env), lock, newer, lab, tmp_path).sequence == 2


def test_acceptance_by_a_process_with_an_outdated_keyring_is_refused(tmp_path: Path, lab: Lab) -> None:
    keyfile = tmp_path / "keys.json"
    k1, k2 = new_key(), new_key()
    keyfile.write_text(json.dumps({"active_key_id": "k1", "keys": {"k1": k1}}))
    keyfile.chmod(0o600)
    env = engine_env(tmp_path / "engine")
    env.pop("ENGINE_STATE_KEY", None)
    env.pop("ENGINE_STATE_KEY_ID", None)
    env["ENGINE_STATE_KEY_FILE"] = str(keyfile)
    service(env)
    stale = repository(env)  # keyring k1 only
    keyfile.write_text(json.dumps({"active_key_id": "k2", "keys": {"k1": k1, "k2": k2}}))
    service(env)  # rotation elsewhere
    lock = MaintenanceLock(Path(env["ENGINE_DATA_DIR"]), timeout_seconds=5)
    with pytest.raises(ConfigurationError):  # the catalog is authenticated by a key it lacks
        accept(stale, lock, load(tmp_path / "b", lab), lab, tmp_path)
    keyfile.write_text(json.dumps({"active_key_id": "k1", "keys": {"k1": k1, "k2": k2}}))
    behind = repository(env)  # has the catalog key, but another active key
    with pytest.raises(EngineError) as exc:
        accept(behind, lock, load(tmp_path / "c", lab), lab, tmp_path)
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE
    keyfile.write_text(json.dumps({"active_key_id": "k2", "keys": {"k1": k1, "k2": k2}}))
    assert repository(env).lpa_acceptance() is None


# ------------------------------------------------------------------------------ state v2
def _prepared(prepare: Any, attrs: bytes | None = None) -> PreparedSignature:
    prepared: PreparedSignature = prepare()
    return dataclasses.replace(prepared, signed_attrs_der=attrs) if attrs is not None else prepared


def _attrs_with(policy_attribute: bytes) -> bytes:
    from asn1crypto import cms

    base = [
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [b"\x11" * 32]}),
        cms.CMSAttribute.load(policy_attribute),
    ]
    return cms.CMSAttributes(base).dump(force=True)


def _adrb() -> SignaturePolicy:
    policy = generation_entry("icpbr-pades-rb")
    assert policy is not None
    return policy


ADRB = _adrb()
ENABLED = (dataclasses.replace(ADRB, generation_enabled=True),)


def v2_binding(policy: SignaturePolicy = ADRB) -> PolicyBinding:
    return binding_for(
        policy, registry_sha256=registry_sha256(), lpa_sha256="a" * 64, lpa_next_update="2027-01-01T00:00:00Z"
    )


def test_state_v1_and_v2_roundtrip_strictly(prepare: Any) -> None:
    prepared = _prepared(prepare)
    v1 = decode_state_document(encode_state(prepared), prepared.prepared_pdf)
    assert v1.schema == SCHEMA
    assert v1.policy is None
    v2 = decode_state_document(encode_state(prepared, v2_binding()), prepared.prepared_pdf)
    assert v2.schema == SCHEMA_V2
    assert v2.policy == v2_binding()
    assert v2.prepared == prepared
    assert decode_state(encode_state(prepared, v2_binding()), prepared.prepared_pdf)[0] == prepared


def _mutate(data: bytes, member: str, value: object) -> bytes:
    doc = json.loads(data)
    if value is None:
        doc.pop(member)
    else:
        doc[member] = value
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("policy_oid", None),  # incomplete v2: never filled in
        ("extra", "x"),
        ("schema", "signport-engine/preparation-state/v3"),  # unknown version
        ("schema", SCHEMA),  # v2 members are never accepted in a v1 state
        ("policy_hash_hex", "ZZ"),
        ("policy_oid", 7),
        ("generation_profile", "adrb pades"),
        ("lpa_next_update", "2027-01-01"),
    ],
)
def test_state_v2_is_strict(prepare: Any, member: str, value: object) -> None:
    prepared = _prepared(prepare)
    data = _mutate(encode_state(prepared, v2_binding()), member, value)
    with pytest.raises(StateIntegrityError):
        decode_state_document(data, prepared.prepared_pdf)


def test_v1_is_never_reinterpreted_as_v2(prepare: Any) -> None:
    prepared = _prepared(prepare)
    data = _mutate(encode_state(prepared), "schema", SCHEMA_V2)
    with pytest.raises(StateIntegrityError, match="schema"):
        decode_state_document(data, prepared.prepared_pdf)


def test_invalid_binding_is_never_encoded(prepare: Any) -> None:
    with pytest.raises(StateIntegrityError, match="policy_oid"):
        encode_state(_prepared(prepare), dataclasses.replace(v2_binding(), policy_oid="x"))


def _decoded(prepare: Any, policy_attr: bytes, binding: PolicyBinding | None) -> Any:
    prepared = _prepared(prepare, _attrs_with(policy_attr))
    return decode_state_document(encode_state(prepared, binding), prepared.prepared_pdf)


def test_v1_state_follows_the_generation_switch(prepare: Any) -> None:
    decoded = decode_state_document(encode_state(_prepared(prepare)), _prepared(prepare).prepared_pdf)
    disabled = (dataclasses.replace(ADRB, generation_enabled=False),)
    check_state_policy("icpbr-pades-rb", decoded, disabled)  # only a build without generation (E7b.1)
    with pytest.raises(EngineError) as exc:
        check_state_policy("icpbr-pades-rb", decoded)  # this build (E7b.2): always CONFLICT
    assert exc.value.code is ErrorCode.CONFLICT
    assert "before ICP-Brasil policy support" in exc.value.message


def test_v2_state_with_a_consistent_binding(prepare: Any) -> None:
    decoded = _decoded(prepare, expected_policy_attribute(ADRB), v2_binding())
    check_state_policy("icpbr-pades-rb", decoded, ENABLED)
    unrelated = (
        *ENABLED,
        dataclasses.replace(
            ADRB,
            internal_id="x-9",
            oid="2.999.9",
            contract_id=None,
            support=frozenset({Support.RECOGNIZED}),
            generation_profile=None,
            generation_enabled=False,
        ),
    )
    check_state_policy("icpbr-pades-rb", decoded, check_registry(unrelated))  # unrelated change: still fine
    check_state_policy("icpbr-pades-rb", decoded)  # this build (E7b.2): generation enabled
    with pytest.raises(EngineError) as exc:
        check_state_policy("icpbr-pades-rb", decoded, (dataclasses.replace(ADRB, generation_enabled=False),))
    assert exc.value.code is ErrorCode.CONFLICT


@pytest.mark.parametrize(
    ("record_policy", "binding_change", "registry_change", "attr", "error"),
    [
        ("other-policy", {}, {}, "ok", StateIntegrityError),
        ("icpbr-pades-rb", {"policy_internal_id": "icpbr-pades-rb-9.9"}, {}, "ok", StateIntegrityError),
        ("icpbr-pades-rb", {"policy_hash_hex": "0" * 64}, {}, "ok", StateIntegrityError),
        ("icpbr-pades-rb", {"policy_file_sha256": "0" * 64}, {}, "ok", StateIntegrityError),
        ("icpbr-pades-rb", {"policy_oid": "2.16.76.1.7.1.11.1.2"}, {}, "ok", StateIntegrityError),
        ("icpbr-pades-rb", {"generation_profile": "adrb-pades/2"}, {}, "ok", StateIntegrityError),
        ("icpbr-pades-rb", {}, {"internal_hash": "1" * 64}, "ok", StateIntegrityError),
        (
            "icpbr-pades-rb",
            {"generation_profile": "adrb-pades/9"},
            {"generation_profile": "adrb-pades/9"},
            "ok",
            EngineError,
        ),
        ("icpbr-pades-rb", {}, {}, "file-hash", StateIntegrityError),  # frozen attribute with the LPA hash
        ("icpbr-pades-rb", {}, {}, "missing", StateIntegrityError),
    ],
)
def test_v2_binding_violations(
    prepare: Any,
    record_policy: str,
    binding_change: dict[str, str],
    registry_change: dict[str, str],
    attr: str,
    error: type[Exception],
) -> None:
    binding = dataclasses.replace(v2_binding(), **binding_change)
    entry = dataclasses.replace(ENABLED[0], **registry_change)
    attribute_policy = {
        "ok": ADRB,
        "file-hash": dataclasses.replace(ADRB, internal_hash=ADRB.file_sha256),
        "missing": dataclasses.replace(ADRB, oid="2.999.1"),
    }[attr]
    decoded = _decoded(prepare, expected_policy_attribute(attribute_policy), binding)
    with pytest.raises(error):
        check_state_policy(record_policy, decoded, (entry,))


# --------------------------------------------------------------- service (E7b.2: see test_e7b2_adrb.py)
def _prepare_view(svc: Any, pki: LabPki, pdf: bytes) -> Any:
    return run(
        svc.prepare(
            pdf,
            document_version_id="01936f3c-0000-7000-8000-0000000000e7",
            expected_document_sha256=sha256_hex(pdf),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
            policy="icpbr-pades-rb",
        )
    )


def test_no_downloads_anywhere(no_network: list[str], tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    bundle = load(tmp_path / "a", lab)
    accept(store, lock, bundle, lab, tmp_path)
    context(store, bundle, lab, tmp_path)
    authenticate(load(tmp_path / "b", lab, crls=()), lab, tmp_path)  # missing evidence: never fetched
    assert no_network == []


# ------------------------------------------------------------- E7B1-R01: order of LPA snapshots
def test_lpa_entry_with_an_incoherent_period_is_refused(lab: Lab) -> None:
    file_sha = hashlib.sha256(lab.pa).hexdigest()
    with pytest.raises(ArtifactError, match="LPA_ENTRY_INCOHERENT"):
        parse_lpa(synthetic_lpa([LpaItem(OTHER_OID, (NOW, NOW), file_sha)], NOW + dt.timedelta(days=30)))


@pytest.mark.parametrize(
    ("next_update", "signed_at", "reason"),
    [
        (dt.timedelta(days=91), None, "LPA_DATES_INCOHERENT"),  # beyond the 90-day cycle
        (dt.timedelta(days=90), None, "LPA_AUTHENTICATED"),
        (dt.timedelta(days=30), dt.timedelta(minutes=5), "LPA_DATES_INCOHERENT"),  # signed in the future
        # E8 B-01 (decision A, 08/12/2026): signingTime is not the start of the publication cycle;
        # an LPA signed more than 90 days before nextUpdate is coherent (was INCOHERENT in E7B1-R01).
        (dt.timedelta(days=30), dt.timedelta(days=-61), "LPA_AUTHENTICATED"),
        (dt.timedelta(days=90), dt.timedelta(days=-400), "LPA_AUTHENTICATED"),  # 90-day bound vs now kept
        (dt.timedelta(days=30), dt.timedelta(days=-60), "LPA_AUTHENTICATED"),
        (dt.timedelta(days=30), dt.timedelta(0), "LPA_AUTHENTICATED"),
    ],
)
def test_lpa_dates_must_be_coherent(
    tmp_path: Path, lab: Lab, next_update: dt.timedelta, signed_at: dt.timedelta | None, reason: str
) -> None:
    lpa = make_lpa(lab, next_update=NOW + next_update)
    signature = sign_lpa(lpa, lab.signer, signing_time=None if signed_at is None else NOW + signed_at)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=signature), lab, tmp_path)
    assert result.reason == reason
    if reason == "LPA_AUTHENTICATED" and signed_at is not None:
        assert result.signed_at == NOW + signed_at


# E8 B-01: the official LPA_PAdES cycle (sanitized, synthetic material; the official LPA is never a
# fixture). Official instants: signingTime 2026-09-15, published cycle 2026-10-03 .. 2027-01-01,
# evaluation 2026-12-08. Reproduced with the same distances around the injectable lab instant NOW
# (the synthetic PKI and evidence are valid there): signed 84 days before the evaluation, nextUpdate
# 24 days after it, i.e. 108 days between signingTime and nextUpdate.
OFFICIAL_SIGNED = dt.timedelta(days=-84)
OFFICIAL_CYCLE_START = dt.timedelta(days=-66)
OFFICIAL_NEXT_UPDATE = dt.timedelta(days=24)


def test_lpa_signed_before_its_publication_cycle_is_authenticated(tmp_path: Path, lab: Lab) -> None:
    assert dt.timedelta(days=108) == OFFICIAL_NEXT_UPDATE - OFFICIAL_SIGNED
    assert dt.timedelta(days=90) == OFFICIAL_NEXT_UPDATE - OFFICIAL_CYCLE_START
    lpa = make_lpa(lab, next_update=NOW + OFFICIAL_NEXT_UPDATE)
    # control: the same LPA signed at the start of its cycle (90 days) was always authenticated,
    # so the 108 days between signingTime and nextUpdate is the only difference (B-01).
    at_cycle_start = sign_lpa(lpa, lab.signer, signing_time=NOW + OFFICIAL_CYCLE_START)
    control = authenticate(
        load(tmp_path / "ctl", lab, lpa=lpa, signature=at_cycle_start), lab, tmp_path, now=NOW
    )
    assert control.reason == "LPA_AUTHENTICATED"
    signature = sign_lpa(lpa, lab.signer, signing_time=NOW + OFFICIAL_SIGNED)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=signature), lab, tmp_path, now=NOW)
    assert (result.status, result.reason) == (LpaStatus.AUTHENTICATED, "LPA_AUTHENTICATED")
    assert result.signed_at == NOW + OFFICIAL_SIGNED
    # and it is accepted (persisted through the authenticated, monotonic mechanism)
    _, store, lock = _store(tmp_path / "store")
    accepted = accept(store, lock, load(tmp_path / "b", lab, lpa=lpa, signature=signature), lab, tmp_path)
    assert (accepted.sequence, accepted.signed_at) == (1, NOW + OFFICIAL_SIGNED)
    assert context(store, load(tmp_path / "c", lab, lpa=lpa, signature=signature), lab, tmp_path).status is (
        ContextStatus.AVAILABLE
    )


@pytest.mark.parametrize(
    ("label", "next_update", "signed_at", "now"),
    [
        ("nextUpdate beyond now + 90 days", dt.timedelta(days=91), OFFICIAL_SIGNED, dt.timedelta(0)),
        ("signingTime in the future", OFFICIAL_NEXT_UPDATE, dt.timedelta(seconds=1), dt.timedelta(0)),
        ("signingTime equal to nextUpdate", OFFICIAL_NEXT_UPDATE, OFFICIAL_NEXT_UPDATE, OFFICIAL_NEXT_UPDATE),
    ],
)
def test_early_signed_lpa_keeps_the_other_date_controls(
    tmp_path: Path,
    lab: Lab,
    label: str,
    next_update: dt.timedelta,
    signed_at: dt.timedelta,
    now: dt.timedelta,
) -> None:
    lpa = make_lpa(lab, next_update=NOW + next_update)
    signature = sign_lpa(lpa, lab.signer, signing_time=NOW + signed_at)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=signature), lab, tmp_path, now=NOW + now)
    assert result.reason == "LPA_DATES_INCOHERENT", label


def test_early_signed_lpa_still_expires(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab, next_update=NOW + OFFICIAL_NEXT_UPDATE)
    signature = sign_lpa(lpa, lab.signer, signing_time=NOW + OFFICIAL_SIGNED)
    bundle = load(tmp_path, lab, lpa=lpa, signature=signature)
    late = NOW + OFFICIAL_NEXT_UPDATE + dt.timedelta(seconds=1)
    assert authenticate(bundle, lab, tmp_path, now=late).reason == "LPA_EXPIRED"


def test_signing_time_attribute_must_be_single_valued(tmp_path: Path, lab: Lab) -> None:
    from asn1crypto import cms

    lpa = make_lpa(lab)
    info = cms.ContentInfo.load(sign_lpa(lpa, lab.signer, signing_time=NOW))
    attrs = info["content"]["signer_infos"][0]["signed_attrs"]
    attrs = cms.CMSAttributes(
        [*attrs, cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": NOW})]})]
    )
    info["content"]["signer_infos"][0]["signed_attrs"] = attrs
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=info.dump(force=True)), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, "LPA_SIGNATURE_ATTRIBUTES_INVALID")


def test_newer_lpa_contradicting_the_accepted_one_is_refused(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    revoked_at = NOW - dt.timedelta(days=1)
    first = load(tmp_path / "a", lab, lpa=make_lpa(lab, revoked=revoked_at))
    accepted = accept(store, lock, first, lab, tmp_path)
    assert accepted.revocations == ((POLICY_OID, revoked_at),)
    undone = load(tmp_path / "b", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90)))
    with pytest.raises(PolicyStateError, match="LPA_UPDATE_CONTRADICTS_ACCEPTED"):
        accept(store, lock, undone, lab, tmp_path)
    assert context(store, undone, lab, tmp_path).status is ContextStatus.NOT_ACCEPTED  # never used
    kept = load(
        tmp_path / "c", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=90), revoked=revoked_at)
    )
    assert accept(store, lock, kept, lab, tmp_path).sequence == 2
    assert store.lpa_acceptance().revocations == ((POLICY_OID, revoked_at),)


def test_revocation_survives_an_intermediate_snapshot_omitting_the_oid(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    digest = hashlib.sha256(lab.pa).hexdigest()
    known = LpaItem(POLICY_OID, PERIOD, digest)
    revoked_at = NOW - dt.timedelta(days=1)
    revoked = LpaItem(FUTURE_OID, PERIOD, digest, revoked_at=revoked_at)
    first = synthetic_lpa([known, revoked], NOW + dt.timedelta(days=60))
    accept(store, lock, load(tmp_path / "first", lab, lpa=first), lab, tmp_path)
    omitted = synthetic_lpa([known], NOW + dt.timedelta(days=61))
    middle = accept(store, lock, load(tmp_path / "middle", lab, lpa=omitted), lab, tmp_path)
    assert middle.revocations == ((FUTURE_OID, revoked_at),)
    restored = synthetic_lpa([known, LpaItem(FUTURE_OID, PERIOD, digest)], NOW + dt.timedelta(days=62))
    with pytest.raises(PolicyStateError, match="LPA_UPDATE_CONTRADICTS_ACCEPTED"):
        accept(store, lock, load(tmp_path / "last", lab, lpa=restored), lab, tmp_path)
    assert store.lpa_acceptance() == middle


def test_newer_lpa_signed_before_the_accepted_one_is_refused(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    lpa = make_lpa(lab)
    first = load(tmp_path / "a", lab, lpa=lpa, signature=sign_lpa(lpa, lab.signer, signing_time=NOW))
    assert accept(store, lock, first, lab, tmp_path).signed_at == NOW
    later = make_lpa(lab, next_update=NOW + dt.timedelta(days=61))
    earlier_signed = load(
        tmp_path / "b",
        lab,
        lpa=later,
        signature=sign_lpa(later, lab.signer, signing_time=NOW - dt.timedelta(days=1)),
    )
    with pytest.raises(PolicyStateError, match="LPA_UPDATE_CONTRADICTS_ACCEPTED"):
        accept(store, lock, earlier_signed, lab, tmp_path)


def test_acceptance_is_idempotent_after_a_crash_after_commit(tmp_path: Path, lab: Lab) -> None:
    from signport_engine.persistence.sqlite import SqlitePreparationRepository

    _, store, lock = _store(tmp_path)
    bundle = load(tmp_path / "a", lab)
    real = SqlitePreparationRepository.store_lpa_acceptance

    def committed_then_crash(self: Any, *args: Any, **kwargs: Any) -> None:
        real(self, *args, **kwargs)
        raise SimulatedCrash("after_commit")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SqlitePreparationRepository, "store_lpa_acceptance", committed_then_crash)
        with pytest.raises(SimulatedCrash):
            accept(store, lock, bundle, lab, tmp_path)
    stored = store.lpa_acceptance()
    assert stored is not None
    assert stored.sequence == 1
    assert accept(store, lock, bundle, lab, tmp_path) == stored  # reprocessing: SAME, no write


def test_concurrent_acceptances_are_serialized_and_monotonic(tmp_path: Path, lab: Lab) -> None:
    _, store, _ = _store(tmp_path)
    bundles = [
        load(tmp_path / f"b{i}", lab, lpa=make_lpa(lab, next_update=NOW + dt.timedelta(days=d)))
        for i, d in enumerate((70, 80, 80))
    ]
    bundles[2] = load(
        tmp_path / "b2x",
        lab,
        lpa=synthetic_lpa(
            [
                LpaItem(
                    POLICY_OID, PERIOD, hashlib.sha256(lab.pa).hexdigest(), uri="http://other.invalid/pa.der"
                )
            ],
            NOW + dt.timedelta(days=80),
        ),
    )
    barrier = threading.Barrier(len(bundles))
    outcomes: list[str] = []
    # Written once: the workers must not rewrite the shared trust directory while others read it.
    trust = trust_store(tmp_path, [lab.pki.root])

    def worker(bundle: PolicyBundle) -> None:
        lock = MaintenanceLock(Path(store_path(tmp_path)), timeout_seconds=30)
        barrier.wait()
        try:
            store_ = repository(engine_env_for(tmp_path))
            run(accept_policy_bundle(store_, lock, bundle, trust=trust, now=NOW))
            outcomes.append("accepted")
        except PolicyStateError as exc:
            outcomes.append(exc.reason)

    threads = [threading.Thread(target=worker, args=(b,)) for b in bundles]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    final = store.lpa_acceptance()
    assert final is not None
    assert final.next_update == NOW + dt.timedelta(days=80)  # never moved backwards
    assert final.sequence == outcomes.count("accepted")
    assert set(outcomes) <= {"accepted", "LPA_ROLLBACK_DETECTED", "LPA_AMBIGUOUS_UPDATE"}
    assert outcomes.count("LPA_AMBIGUOUS_UPDATE") + outcomes.count("accepted") >= 2


# --------------------------------------------- E7B1-R04: role of the LPA signer certificate
def _eku(values: list[str]) -> Any:
    from asn1crypto import x509 as asn1_x509

    return asn1_x509.Extension({"extn_id": "extended_key_usage", "critical": False, "extn_value": values})


def _duplicated_eku(exts: list[Any]) -> list[Any]:
    return [*exts, _eku(["client_auth"])]


def _empty_eku(exts: list[Any]) -> list[Any]:
    return [e for e in exts if e["extn_id"].native != "extended_key_usage"] + [_eku([])]


@pytest.mark.parametrize("edit", [_duplicated_eku, _empty_eku], ids=["duplicated", "empty"])
def test_ambiguous_eku_is_never_presumed_compatible(tmp_path: Path, lab: Lab, edit: Any) -> None:
    signer = reissue_with_extensions(lpa_signer(lab.pki.intermediate), lab.pki.intermediate, edit)
    result = authenticate(load(tmp_path, lab, signer=signer), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, "LPA_SIGNER_EKU_AMBIGUOUS")


def test_malformed_signer_extensions_fail_closed(tmp_path: Path, lab: Lab) -> None:
    from asn1crypto import x509 as asn1_x509

    def duplicate_key_usage(exts: list[Any]) -> list[Any]:
        ku = next(e for e in exts if e["extn_id"].native == "key_usage")
        return [*exts, asn1_x509.Extension.load(ku.dump())]

    signer = reissue_with_extensions(
        lpa_signer(lab.pki.intermediate), lab.pki.intermediate, duplicate_key_usage
    )
    result = authenticate(load(tmp_path, lab, signer=signer), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, "LPA_SIGNER_CERTIFICATE_MALFORMED")


# ------------------------------------------------- E7B1-R05: authentication is current, not cached
def test_accepted_lpa_is_history_and_usability_is_decided_now(tmp_path: Path, lab: Lab) -> None:
    """The accepted record stays; the context is re-evaluated at every use against the signer's
    validity, the revocation evidence and the trust store (no reuse of an earlier result)."""
    _, store, lock = _store(tmp_path)
    short_crl = (crl(lab.pki.root), crl(lab.pki.intermediate, next_update=NOW + dt.timedelta(days=2)))
    bundle = load(tmp_path / "a", lab, crls=short_crl)
    accepted = accept(store, lock, bundle, lab, tmp_path)
    assert context(store, bundle, lab, tmp_path).available
    # the revocation evidence expires long before the LPA nextUpdate (NOW + 60 days)
    stale = context(store, bundle, lab, tmp_path, now=NOW + dt.timedelta(days=3))
    assert (stale.status, stale.reason) == (
        ContextStatus.NOT_AUTHENTICATED,
        "LPA_SIGNER_REVOCATION_INDETERMINATE",
    )
    assert store.lpa_acceptance() == accepted  # history unchanged
    # a revocation learnt later: same LPA, new evidence provisioned (no re-acceptance needed)
    revoking = (crl(lab.pki.root), crl(lab.pki.intermediate, revoked=(lab.signer.cert,)))
    revoked = context(store, load(tmp_path / "b", lab, crls=revoking), lab, tmp_path)
    assert (revoked.status, revoked.reason) == (
        ContextStatus.NOT_AUTHENTICATED,
        "LPA_SIGNER_REVOCATION_FAILED",
    )
    # a trust store without the anchor (configuration change)
    other_root = make_root("UNRELATED ROOT")
    no_anchor = run(
        evaluate_policy_context(store, bundle, trust=trust_store(tmp_path / "t", [other_root]), now=NOW)
    )
    assert (no_anchor.status, no_anchor.reason) == (ContextStatus.NOT_AUTHENTICATED, "LPA_TRUST_UNAVAILABLE")


def test_signer_expiring_before_next_update_ends_the_context(tmp_path: Path, lab: Lab) -> None:
    _, store, lock = _store(tmp_path)
    signer = lpa_signer(lab.pki.intermediate, not_after=NOW + dt.timedelta(days=5))
    crls = (
        crl(lab.pki.root, next_update=NOW + dt.timedelta(days=30)),
        crl(lab.pki.intermediate, next_update=NOW + dt.timedelta(days=30)),
    )
    bundle = load(tmp_path / "a", lab, signer=signer, crls=crls)
    accept(store, lock, bundle, lab, tmp_path)
    late = context(store, bundle, lab, tmp_path, now=NOW + dt.timedelta(days=6))
    assert late.status is ContextStatus.NOT_AUTHENTICATED
    assert "VALIDITY_PERIOD" in late.reason


def test_every_context_evaluation_authenticates_again(
    tmp_path: Path, lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    from signport_engine.policies.icp_brasil import state as state_mod

    _, store, lock = _store(tmp_path)
    bundle = load(tmp_path / "a", lab)
    accept(store, lock, bundle, lab, tmp_path)
    calls: list[dt.datetime] = []
    real = state_mod.authenticate_lpa

    async def counting(*args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs["now"])
        return await real(*args, **kwargs)

    monkeypatch.setattr(state_mod, "authenticate_lpa", counting)
    for _ in range(3):
        assert context(store, bundle, lab, tmp_path).available
    assert len(calls) == 3


# --------------------------------------------------- E7B1-R06: policies unknown to the registry
FUTURE_OID = "2.999.7.1.11.1.9"


def test_unknown_future_policy_in_the_lpa_does_not_interfere(tmp_path: Path, lab: Lab) -> None:
    """A legitimate entry for a policy this build does not know (synthetic future version) is
    parsed strictly, authorizes nothing and does not invalidate the LPA for the supported one."""
    file_sha = hashlib.sha256(lab.pa).hexdigest()
    future = synthetic_pa(FUTURE_OID, PERIOD)
    lpa = synthetic_lpa(
        [
            LpaItem(POLICY_OID, PERIOD, file_sha),
            LpaItem(FUTURE_OID, (NOW, NOW + dt.timedelta(days=4000)), hashlib.sha256(future).hexdigest()),
        ],
        NOW + dt.timedelta(days=60),
    )
    _, store, lock = _store(tmp_path)
    bundle = load(tmp_path / "a", lab, lpa=lpa)
    assert bundle.lpa.entry(FUTURE_OID) is not None
    accept(store, lock, bundle, lab, tmp_path)
    ctx = context(store, bundle, lab, tmp_path)
    assert ctx.available
    enabled = dataclasses.replace(lab.entry, generation_enabled=True)
    assert generation_refusal(enabled, ctx, NOW) is None  # the supported policy stays usable
    assert by_oid(FUTURE_OID, lab.registry) is None  # the future one is never authorized
    assert generation_refusal(None, ctx, NOW) == "POLICY_NOT_SUPPORTED_FOR_GENERATION"


@pytest.mark.parametrize(
    ("items", "code"),
    [
        ("known-wrong-digest", "LPA_POLICY_DIGEST_MISMATCH"),
        ("known-other-period", "LPA_POLICY_PERIOD_MISMATCH"),
        ("duplicate", "LPA_DUPLICATE_POLICY"),
        ("unknown-duplicate", "LPA_DUPLICATE_POLICY"),
        ("malformed", "PolicyInfo"),
    ],
)
def test_lpa_entry_defects_are_distinguished(tmp_path: Path, lab: Lab, items: str, code: str) -> None:
    file_sha = hashlib.sha256(lab.pa).hexdigest()
    good = LpaItem(POLICY_OID, PERIOD, file_sha)
    future = LpaItem(FUTURE_OID, PERIOD, "b" * 64)
    lists = {
        "known-wrong-digest": [LpaItem(POLICY_OID, PERIOD, "c" * 64)],
        "known-other-period": [LpaItem(POLICY_OID, (PERIOD[0], PERIOD[1] + dt.timedelta(1)), file_sha)],
        "duplicate": [good, good],
        "unknown-duplicate": [good, future, future],
    }
    if items == "malformed":
        lpa = seq(seq(seq(oid(POLICY_OID))), gentime(NOW + dt.timedelta(days=60)))
    else:
        lpa = synthetic_lpa(lists[items], NOW + dt.timedelta(days=60))
    with pytest.raises(ConfigurationError, match=code):
        load(tmp_path, lab, lpa=lpa)


# ------------------------------------------------------ E7B1-R08: every bound member is checked
@pytest.mark.parametrize(
    "change",
    [
        {"policy_version": "1.2"},
        {"policy_hash_algorithm": "2.16.840.1.101.3.4.2.3"},
        {"policy_oid": "2.16.76.1.7.1.11.1.3.1"},
        {"policy_internal_id": "icpbr-pades-rb-1.2"},
        {"policy_id": "icpbr-pades-rt"},
    ],
)
def test_v2_binding_members_must_all_agree(prepare: Any, change: dict[str, str]) -> None:
    decoded = _decoded(prepare, expected_policy_attribute(ADRB), dataclasses.replace(v2_binding(), **change))
    with pytest.raises(StateIntegrityError):
        check_state_policy("icpbr-pades-rb", decoded, ENABLED)


def test_v2_lpa_context_must_be_a_real_instant(prepare: Any) -> None:
    prepared = _prepared(prepare)
    data = _mutate(encode_state(prepared, v2_binding()), "lpa_next_update", "2027-13-40T25:61:61Z")
    with pytest.raises(StateIntegrityError, match="lpa_next_update"):
        decode_state_document(data, prepared.prepared_pdf)
    with pytest.raises(StateIntegrityError, match="lpa_next_update"):
        encode_state(prepared, dataclasses.replace(v2_binding(), lpa_next_update="2027-02-30T00:00:00Z"))


def test_expected_attribute_never_comes_from_the_frozen_bytes(prepare: Any) -> None:
    """Binding and frozen attribute consistently forged with another hash: the registry decides."""
    forged = dataclasses.replace(ADRB, internal_hash="1" * 64)
    decoded = _decoded(
        prepare,
        expected_policy_attribute(forged),
        dataclasses.replace(v2_binding(), policy_hash_hex="1" * 64),
    )
    with pytest.raises(StateIntegrityError):
        check_state_policy("icpbr-pades-rb", decoded, ENABLED)


# ===================================================================== attached CMS (ITI, 2026-12-17)
# The one other representation of the LPA signature that is accepted; see lpa_cms.py. Synthetic only.
MALFORMED = "LPA_SIGNATURE_MALFORMED"
MISMATCH = "LPA_CONTENT_MISMATCH"


def attached(lab: Lab, lpa: bytes, **kw: Any) -> bytes:
    signing_time = kw.pop("signing_time", None)
    return attach_lpa(sign_lpa(lpa, lab.signer, signing_time=signing_time), lpa, **kw)


def refused(lpa: bytes, signature: bytes) -> str:
    with pytest.raises(AttachedCmsError) as caught:
        detach_attached_cms(lpa, signature)
    return caught.value.reason


# ------------------------------------------------------------------------------ acceptance
@pytest.mark.parametrize("kw", [{}, {"segment": 7}, {"segment": None}, {"indefinite_certificates": False}])
def test_attached_ber_with_identical_content_is_authenticated(
    tmp_path: Path, lab: Lab, kw: dict[str, Any]
) -> None:
    lpa = make_lpa(lab)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=attached(lab, lpa, **kw)), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.AUTHENTICATED, "LPA_AUTHENTICATED")
    assert result.signer_certificate_sha256 == hashlib.sha256(lab.signer.der).hexdigest()


def test_detached_der_is_unchanged(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer)
    bundle = load(tmp_path / "d", lab, lpa=lpa, signature=detached)
    again = load(tmp_path / "a", lab, lpa=lpa, signature=attached(lab, lpa))
    first = authenticate(bundle, lab, tmp_path)
    second = authenticate(again, lab, tmp_path)
    assert first.reason == second.reason == "LPA_AUTHENTICATED"
    assert (first.signer_certificate_sha256, first.signed_at) == (
        second.signer_certificate_sha256,
        second.signed_at,
    )


def test_signing_time_survives_the_attached_form(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    signature = attached(lab, lpa, signing_time=NOW - dt.timedelta(days=2))
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=signature), lab, tmp_path)
    assert result.reason == "LPA_AUTHENTICATED"
    assert result.signed_at == NOW - dt.timedelta(days=2)


def test_reduction_keeps_every_signed_byte(lab: Lab) -> None:
    from asn1crypto import cms

    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer, signing_time=NOW - dt.timedelta(days=1))
    reduced = detach_attached_cms(lpa, attach_lpa(detached, lpa))
    original = cms.ContentInfo.load(detached)["content"]
    rebuilt = cms.ContentInfo.load(reduced, strict=True)["content"]
    assert rebuilt["signer_infos"].dump() == original["signer_infos"].dump()
    assert rebuilt["digest_algorithms"].dump() == original["digest_algorithms"].dump()
    assert rebuilt["encap_content_info"]["content"].native is None  # detached again
    assert [c.dump() for c in rebuilt["certificates"]] == [c.dump() for c in original["certificates"]]


# ------------------------------------------------------------------- content binding
def test_modified_embedded_content_is_refused(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    signature = attached(lab, lpa, segment=None)
    at = signature.index(lpa)
    forged = bytearray(signature)
    forged[at + len(lpa) // 2] ^= 0x01
    assert refused(lpa, bytes(forged)) == MISMATCH
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=bytes(forged)), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, MISMATCH)


def test_modified_external_lpa_is_refused(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    other = make_lpa(lab, next_update=NOW + dt.timedelta(days=61))
    signature = attached(lab, lpa)  # embeds and signs `lpa`, but the provisioned file is `other`
    assert refused(other, signature) == MISMATCH
    result = authenticate(load(tmp_path, lab, lpa=other, signature=signature), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, MISMATCH)


def test_embedded_content_that_is_a_prefix_or_extension_is_refused(lab: Lab) -> None:
    lpa = make_lpa(lab)
    assert refused(lpa + b"\x00", attached(lab, lpa)) == MISMATCH
    assert refused(lpa[:-1], attached(lab, lpa)) == MISMATCH
    assert refused(lpa, attached(lab, lpa + b"\x00")) == MISMATCH


def test_signature_over_other_content_inside_an_honest_container(tmp_path: Path, lab: Lab) -> None:
    """The container embeds exactly the provisioned LPA, but the signature covers other bytes."""
    lpa = make_lpa(lab)
    other = make_lpa(lab, next_update=NOW + dt.timedelta(days=61))
    swapped = attach_lpa(sign_lpa(other, lab.signer), lpa)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=swapped), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, MISMATCH)


# ----------------------------------------------------------------- signature tampering
def test_signature_value_and_signed_attributes_tampering(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    signature = attached(lab, lpa, signing_time=NOW - dt.timedelta(days=1))
    value = bytearray(signature)
    value[-12] ^= 0xFF  # inside the RSA value: no unsigned attributes, then three EOC pairs
    bad_value = authenticate(load(tmp_path / "v", lab, lpa=lpa, signature=bytes(value)), lab, tmp_path)
    assert (bad_value.status, bad_value.reason) == (LpaStatus.FAILED, "LPA_SIGNATURE_INVALID")
    # Last UTCTime (YYMMDDHHMMSSZ): signingTime, after the certificates. The last digit of the seconds:
    # changed, it is still a time on any day; another month may not have the day.
    time_at = signature.rindex(b"\x17\x0d") + 2 + 11
    attrs = bytearray(signature)
    attrs[time_at] ^= 0x01
    bad_attrs = authenticate(load(tmp_path / "a", lab, lpa=lpa, signature=bytes(attrs)), lab, tmp_path)
    assert bad_attrs.status is LpaStatus.FAILED
    assert bad_attrs.reason == "LPA_SIGNATURE_INVALID"


# --------------------------------------------------------- ambiguous or unsupported shapes
def _surgery(lab: Lab) -> tuple[bytes, bytes]:
    lpa = make_lpa(lab)
    return lpa, attached(lab, lpa, segment=None)


def test_unsupported_and_ambiguous_representations_are_malformed(lab: Lab) -> None:
    lpa, good = _surgery(lab)
    assert detach_attached_cms(lpa, good)  # control
    eoc = b"\x00\x00"
    cases: dict[str, bytes] = {
        "trailing data": good + b"\x00",
        "trailing end-of-contents": good + eoc,
        "truncated": good[:-2],
        "truncated mid-signature": good[: len(good) // 2],
        "empty": b"",
        "not a sequence": b"\x31" + good[1:],
        "definite outer, wrong length": b"\x30\x05" + good[2:],
        "wrong content type": good.replace(
            bytes.fromhex("2a864886f70d010702"), bytes.fromhex("2a864886f70d010701"), 1
        ),
        "wrong eContentType": good.replace(
            bytes.fromhex("2a864886f70d010701"), bytes.fromhex("2a864886f70d010707"), 1
        ),
        "high tag number": b"\x30\x80\x3f\x01\x00\x00\x00",
        "indefinite on a primitive tag": attach_lpa(
            sign_lpa(lpa, lab.signer), lpa, content_element=b"\x04\x80" + lpa + b"\x00\x00"
        ),
    }
    for label, data in cases.items():
        assert refused(lpa, data) == MALFORMED, label


def test_nested_or_indefinite_segments_are_malformed(lab: Lab) -> None:
    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer)

    def build(element: bytes) -> bytes:
        return attach_lpa(detached, lpa, content_element=element)

    one = b"\x04" + _len(len(lpa)) + lpa
    assert detach_attached_cms(lpa, build(b"\x24\x80" + one + b"\x00\x00"))  # control: honest segment
    assert detach_attached_cms(lpa, build(one))  # control: primitive
    assert refused(lpa, build(b"\x24\x80" + b"\x24\x80" + one + b"\x00\x00" + b"\x00\x00")) == MALFORMED
    assert refused(lpa, build(b"\x24\x80" + b"\x04\x80" + lpa + b"\x00\x00" + b"\x00\x00")) == MALFORMED
    assert refused(lpa, build(b"\x24\x80\x00\x00")) == MALFORMED  # constructed, no segment
    assert (
        refused(lpa, build(b"\x24\x80" + b"\x0c" + one[1:] + b"\x00\x00")) == MALFORMED
    )  # not an OCTET STRING
    assert refused(lpa, build(one + one)) == MALFORMED  # two content elements


def test_structure_outside_the_grammar_is_malformed(lab: Lab) -> None:
    from asn1crypto import cms

    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer)
    good = attach_lpa(detached, lpa)
    info = cms.ContentInfo.load(detached)["content"]["signer_infos"].dump()
    # a second signer (the SET content repeated)
    two = b"\x31" + _len(len(info) - _hdr(info) + len(info) - _hdr(info)) + info[_hdr(info) :] * 2
    assert refused(lpa, good.replace(info, two, 1)) == MALFORMED
    # a crls [1] element before signerInfos
    assert refused(lpa, good.replace(info, b"\xa1\x00" + info, 1)) == MALFORMED
    # an unknown extra element after signerInfos
    assert refused(lpa, good.replace(info, info + b"\x05\x00", 1)) == MALFORMED
    # signerInfos with an indefinite length
    assert refused(lpa, good.replace(info, b"\x31\x80" + info[_hdr(info) :] + b"\x00\x00", 1)) == MALFORMED
    digests = cms.ContentInfo.load(detached)["content"]["digest_algorithms"].dump()
    assert (
        refused(lpa, good.replace(digests, b"\x31\x80" + digests[_hdr(digests) :] + b"\x00\x00", 1))
        == MALFORMED
    )
    # a certificate set holding something other than a definite Certificate
    assert refused(lpa, good.replace(b"\xa0\x80\x30\x82", b"\xa0\x80\x31\x82", 1)) == MALFORMED


def _hdr(blob: bytes) -> int:
    return 2 if blob[1] < 0x80 else 2 + (blob[1] & 0x7F)


def _len(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def test_non_minimal_and_oversized_lengths_are_malformed(lab: Lab) -> None:
    lpa, good = _surgery(lab)
    # a long-form length for a short value inside the covered SignedData version
    assert refused(lpa, good.replace(b"\x02\x01\x01", b"\x02\x81\x01\x01", 1)) == MALFORMED
    # a length that runs past the end of the data
    assert refused(lpa, good.replace(b"\x02\x01\x01", b"\x02\x84\x7f\xff\xff\xff\x01", 1)) == MALFORMED
    assert refused(lpa, b"\x30" * (MAX_CMS_BYTES + 1)) == MALFORMED


def test_nesting_bombs_are_bounded(lab: Lab) -> None:
    lpa = make_lpa(lab)
    bomb = b"\x30\x80" * 20000 + b"\x00\x00" * 20000
    assert refused(lpa, bomb[:MAX_CMS_BYTES]) == MALFORMED
    deep = b"\x30\x80\x06\x09" + bytes.fromhex("2a864886f70d010702") + b"\xa0\x80" + b"\x30\x80" * 40
    assert refused(lpa, deep + b"\x00\x00" * 42) == MALFORMED
    # content that matches, split into more segments than the reader allows: only the limit refuses it
    one = b"\x04" + _len(len(lpa)) + lpa
    many = b"\x24\x80" + one + b"\x04\x00" * 5000 + b"\x00\x00"
    assert refused(lpa, attach_lpa(sign_lpa(lpa, lab.signer), lpa, content_element=many)) == MALFORMED


def test_a_reader_defect_is_a_refusal_not_an_acceptance(
    tmp_path: Path, lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    lpa = make_lpa(lab)
    bundle = load(tmp_path, lab, lpa=lpa, signature=attached(lab, lpa))

    def broken(*_: object) -> bytes:
        raise RuntimeError("unexpected")

    monkeypatch.setattr("signport_engine.policies.icp_brasil.lpa.detach_attached_cms", broken)
    result = authenticate(bundle, lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, MALFORMED)


# ----------------------------------------------------- the rest of the controls still apply
def test_untrusted_signer_in_an_attached_signature_is_not_trusted(tmp_path: Path, lab: Lab) -> None:
    rogue_root = make_root("ROGUE ROOT - NOT TRUSTED")
    rogue_ca = make_intermediate(rogue_root, "ROGUE CA")
    signer = lpa_signer(rogue_ca)
    lpa = make_lpa(lab)
    signature = attach_lpa(sign_lpa(lpa, signer, chain=(rogue_ca, rogue_root)), lpa)
    bundle = load(
        tmp_path,
        lab,
        lpa=lpa,
        signature=signature,
        certificates=(rogue_ca.der,),
        crls=(crl(rogue_root), crl(rogue_ca)),
    )
    result = authenticate(bundle, lab, tmp_path)
    assert result.status is not LpaStatus.AUTHENTICATED
    assert "CHAIN" in result.reason


def test_revoked_signer_in_an_attached_signature_fails(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    crls = (crl(lab.pki.root), crl(lab.pki.intermediate, revoked=(lab.signer.cert,)))
    bundle = load(tmp_path, lab, lpa=lpa, signature=attached(lab, lpa), crls=crls)
    result = authenticate(bundle, lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, "LPA_SIGNER_REVOCATION_FAILED")


def test_missing_revocation_evidence_stays_indeterminate(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=attached(lab, lpa), crls=()), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.INDETERMINATE, "LPA_SIGNER_REVOCATION_INDETERMINATE")


def test_wrong_signer_identity_in_an_attached_signature_fails(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    signer = lpa_signer(lab.pki.intermediate, cnpj="99888777000166")
    signature = attach_lpa(sign_lpa(lpa, signer), lpa)
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=signature, signer=signer), lab, tmp_path)
    assert (result.status, result.reason) == (LpaStatus.FAILED, "LPA_SIGNER_IDENTITY_MISMATCH")


def test_freshness_controls_are_unchanged_for_the_attached_form(tmp_path: Path, lab: Lab) -> None:
    """Container verification is one thing, normative acceptance another: a perfect container does
    not outrun ``nextUpdate`` or the 90-day horizon (the published ITI LPA is in the second case until
    its cycle begins)."""
    soon = make_lpa(lab, next_update=NOW + dt.timedelta(hours=1))
    bundle = load(tmp_path / "a", lab, lpa=soon, signature=attached(lab, soon))
    late = authenticate(bundle, lab, tmp_path, now=bundle.lpa.next_update + dt.timedelta(seconds=1))
    assert (late.status, late.reason) == (LpaStatus.FAILED, "LPA_EXPIRED")
    far = make_lpa(lab, next_update=NOW + dt.timedelta(days=91))
    signature = attached(lab, far, signing_time=NOW - dt.timedelta(days=2))
    assert detach_attached_cms(far, signature)  # the container is fine ...
    result = authenticate(load(tmp_path / "b", lab, lpa=far, signature=signature), lab, tmp_path)
    assert (result.status, result.reason) == (
        LpaStatus.FAILED,
        "LPA_DATES_INCOHERENT",
    )  # ... the dates are not
    on_the_day = NOW + dt.timedelta(days=1)  # exactly 90 days before nextUpdate
    ok = authenticate(load(tmp_path / "c", lab, lpa=far, signature=signature), lab, tmp_path, now=on_the_day)
    assert ok.reason == "LPA_AUTHENTICATED"


# ------------------------------------- detached with BER wrappers (the ITI's form of 2026-12-28)
def verdict(tmp_path: Path, lab: Lab, lpa: bytes, signature: bytes, **kw: Any) -> tuple[LpaStatus, str]:
    result = authenticate(load(tmp_path, lab, lpa=lpa, signature=signature, **kw), lab, tmp_path)
    return result.status, result.reason


def not_normalized(signature: bytes) -> str:
    with pytest.raises(AttachedCmsError) as caught:
        normalize_detached_cms(signature)
    return caught.value.reason


def test_detached_ber_wrappers_become_the_same_der_signature(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer, signing_time=NOW - dt.timedelta(days=1))
    published = ber_detached(detached)
    assert published != detached
    assert normalize_detached_cms(published) == detached  # every byte, covered or not
    assert verdict(tmp_path, lab, lpa, published) == (LpaStatus.AUTHENTICATED, "LPA_AUTHENTICATED")


def test_detached_ber_over_another_lpa_or_altered_is_refused(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    other = make_lpa(lab, next_update=NOW + dt.timedelta(days=61))
    good = ber_detached(sign_lpa(lpa, lab.signer, signing_time=NOW - dt.timedelta(days=1)))
    assert verdict(tmp_path / "o", lab, other, good) == (LpaStatus.FAILED, MISMATCH)
    # In signingTime, the last digit of the seconds: changed, it is still a time on any day.
    for name, at in (("value", len(good) - 12), ("attributes", good.rindex(b"\x17\x0d") + 2 + 11)):
        altered = bytearray(good)
        altered[at] ^= 0x01
        assert verdict(tmp_path / name, lab, lpa, bytes(altered)) == (
            LpaStatus.FAILED,
            "LPA_SIGNATURE_INVALID",
        ), name


def test_detached_ber_outside_the_grammar_is_malformed(tmp_path: Path, lab: Lab) -> None:
    from asn1crypto import cms

    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer)
    good = ber_detached(detached)
    signed = cms.ContentInfo.load(detached)["content"]
    info, digests = signed["signer_infos"].dump(), signed["digest_algorithms"].dump()
    loose = b"\x31\x80" + info[_hdr(info) :] + b"\x00\x00"
    one = info[_hdr(info) :]
    loose_signer = b"\x30\x80" + one[_hdr(one) :] + b"\x00\x00"
    cases = {
        "trailing data": good + b"\x00",
        "truncated": good[:-2],
        "empty": b"",
        "embedded content": ber_detached(detached, content=b"\xa0\x80\x04\x01x\x00\x00"),
        "empty content element": ber_detached(detached, content=b"\xa0\x80\x00\x00"),
        "revocation lists inside": good.replace(info, b"\xa1\x00" + info, 1),
        "unknown element": good.replace(info, info + b"\x05\x00", 1),
        "two signers": good.replace(info, b"\x31" + _len(2 * len(one)) + one * 2, 1),
        "indefinite signerInfos": good.replace(info, loose, 1),
        "indefinite SignerInfo": good.replace(info, b"\x31" + _len(len(loose_signer)) + loose_signer, 1),
        "indefinite digestAlgorithms": good.replace(
            digests, b"\x31\x80" + digests[_hdr(digests) :] + b"\x00\x00", 1
        ),
        "non-minimal length": good.replace(b"\x02\x01\x01", b"\x02\x81\x01\x01", 1),
        "too large": b"\x30\x80" + b"\x00" * MAX_CMS_BYTES,
        "nested too deep": b"\x30\x80" * 20000,
    }
    for label, data in cases.items():
        assert data != good, label
        assert not_normalized(data) == MALFORMED, label
    # The whole path refuses them too, whichever route it takes.
    for i, label in enumerate(("embedded content", "indefinite SignerInfo", "two signers")):
        assert verdict(tmp_path / str(i), lab, lpa, cases[label])[0] is LpaStatus.FAILED, label


def test_indefinite_lengths_under_a_definite_outer_length_are_refused(tmp_path: Path, lab: Lab) -> None:
    """The route is chosen by the outermost length, so the other one must not be a way around it."""
    from asn1crypto import cms

    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer)
    require_definite_lengths(detached)  # control
    signed = cms.ContentInfo.load(detached)["content"]
    info = signed["signer_infos"].dump()
    one = info[_hdr(info) :]
    loose = b"\x30\x80" + one[_hdr(one) :] + b"\x00\x00"
    body = signed.untag().dump()
    inner = body[_hdr(body) :].replace(info, b"\x31" + _len(len(loose)) + loose, 1)
    inner = b"\x30" + _len(len(inner)) + inner
    outer = cms.ContentInfo.load(detached)["content_type"].dump() + b"\xa0" + _len(len(inner)) + inner
    crafted = b"\x30" + _len(len(outer)) + outer
    assert cms.ContentInfo.load(crafted, strict=True)["content"]["signer_infos"].native  # readable BER
    assert verdict(tmp_path, lab, lpa, crafted) == (LpaStatus.FAILED, MALFORMED)


@pytest.mark.parametrize("form", ["der", "ber", "attached"])
def test_signed_attributes_out_of_der_order_are_refused(tmp_path: Path, lab: Lab, form: str) -> None:
    """RFC 5652, 5.3: signedAttrs are DER even when the rest is BER. The signature is valid over the
    bytes as sent, so only the encoding check can refuse it."""
    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer, signing_time=NOW - dt.timedelta(days=1))
    info = cms_info(detached)
    attributes = [a.dump() for a in info["signed_attrs"]]
    ordered, swapped = b"".join(attributes), b"".join(reversed(attributes))
    assert ordered != swapped
    covered = b"\x31" + _len(len(swapped)) + swapped
    value = lab.signer.key.sign(covered, padding.PKCS1v15(), hashes.SHA256())
    crafted = detached.replace(ordered, swapped, 1).replace(info["signature"].native, value, 1)
    signature = {"der": crafted, "ber": ber_detached(crafted), "attached": attach_lpa(crafted, lpa)}[form]
    assert swapped in signature
    assert verdict(tmp_path, lab, lpa, signature) == (LpaStatus.FAILED, "LPA_SIGNATURE_ATTRIBUTES_INVALID")


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("30083106040162040161", id="set-out-of-order-inside"),
        pytest.param("3003010101", id="boolean-one"),
        pytest.param("240304016a", id="constructed-string"),
    ],
)
def test_an_unknown_signed_attribute_that_is_not_der_is_refused(tmp_path: Path, lab: Lab, value: str) -> None:
    """The library keeps the value of an attribute it does not know as it came, so the walk refuses it."""
    lpa = make_lpa(lab)
    detached = sign_lpa(lpa, lab.signer, signing_time=NOW - dt.timedelta(days=1))

    def with_unknown(raw: bytes) -> bytes:
        info = cms_info(detached)
        attributes = [a.dump() for a in info["signed_attrs"]]
        extra = b"\x06\x03\x2a\x03\x04" + b"\x31" + _len(len(raw)) + raw
        extra = b"\x30" + _len(len(extra)) + extra
        body = b"".join(sorted([*attributes, extra]))
        covered = b"\x31" + _len(len(body)) + body
        old = info["signature"].native
        signed = lab.signer.key.sign(covered, padding.PKCS1v15(), hashes.SHA256())
        parts = [
            info["version"].dump(),
            info["sid"].dump(),
            info["digest_algorithm"].dump(),
            b"\xa0" + covered[1:],
            info["signature_algorithm"].dump(),
            b"\x04" + _len(len(old)) + signed,
        ]
        one = b"".join(parts)
        one = b"\x30" + _len(len(one)) + one
        whole = ber_detached(detached)
        before = cms_infos(detached)
        return whole.replace(before, b"\x31" + _len(len(one)) + one, 1)

    good = with_unknown(bytes.fromhex("3003020101"))
    assert verdict(tmp_path / "g", lab, lpa, good) == (LpaStatus.AUTHENTICATED, "LPA_AUTHENTICATED")
    bad = with_unknown(bytes.fromhex(value))
    assert verdict(tmp_path / "b", lab, lpa, bad) == (LpaStatus.FAILED, "LPA_SIGNATURE_ATTRIBUTES_INVALID")


def cms_infos(detached: bytes) -> bytes:
    from asn1crypto import cms

    return cms.ContentInfo.load(detached)["content"]["signer_infos"].dump()


def cms_info(detached: bytes) -> Any:
    from asn1crypto import cms

    return cms.ContentInfo.load(detached)["content"]["signer_infos"][0]


def test_the_other_controls_apply_to_detached_ber(tmp_path: Path, lab: Lab) -> None:
    lpa = make_lpa(lab)
    good = ber_detached(sign_lpa(lpa, lab.signer))
    revoked = (crl(lab.pki.root), crl(lab.pki.intermediate, revoked=(lab.signer.cert,)))
    assert verdict(tmp_path / "r", lab, lpa, good, crls=revoked) == (
        LpaStatus.FAILED,
        "LPA_SIGNER_REVOCATION_FAILED",
    )
    assert verdict(tmp_path / "m", lab, lpa, good, crls=()) == (
        LpaStatus.INDETERMINATE,
        "LPA_SIGNER_REVOCATION_INDETERMINATE",
    )
    signer = lpa_signer(lab.pki.intermediate, cnpj="99888777000166")
    assert verdict(tmp_path / "i", lab, lpa, ber_detached(sign_lpa(lpa, signer)), signer=signer) == (
        LpaStatus.FAILED,
        "LPA_SIGNER_IDENTITY_MISMATCH",
    )
    far = make_lpa(lab, next_update=NOW + dt.timedelta(days=91))
    assert verdict(tmp_path / "f", lab, far, ber_detached(sign_lpa(far, lab.signer))) == (
        LpaStatus.FAILED,
        "LPA_DATES_INCOHERENT",
    )


def test_a_defect_of_the_detached_reader_is_a_refusal(
    tmp_path: Path, lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    lpa = make_lpa(lab)
    signature = ber_detached(sign_lpa(lpa, lab.signer))

    def broken(*_: object) -> bytes:
        raise RuntimeError("unexpected")

    monkeypatch.setattr("signport_engine.policies.icp_brasil.lpa.normalize_detached_cms", broken)
    assert verdict(tmp_path, lab, lpa, signature) == (LpaStatus.FAILED, MALFORMED)
