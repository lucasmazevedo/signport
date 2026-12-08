# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7c.2 normative evaluation of one signature against the ICP-Brasil registry.

No PDFs: ``evaluate`` is called with hand-built DER attributes, the real ``REGISTRY`` (AD-RB 1.3),
a lab signer certificate and a synthetic LPA. Only the registry values are official; every
certificate, LPA and signature input is synthetic.
"""

import dataclasses
import datetime as dt
import hashlib
from collections.abc import Callable, Mapping, Sequence
from types import SimpleNamespace
from typing import Any

import pytest
from asn1crypto import cms, core
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID
from pyhanko.pdf_utils.generic import DictionaryObject, NameObject, TextStringObject
from support.icp_policy import LpaItem, octet, oid, reissue_with_extensions, seq, synthetic_lpa, tlv
from support.pki import NOW, Issued, LabPki, make_end_entity, synthetic_name

from signport_engine.policies.icp_brasil import evaluator as ev
from signport_engine.policies.icp_brasil.acceptance import LpaAcceptance
from signport_engine.policies.icp_brasil.artifacts import parse_lpa
from signport_engine.policies.icp_brasil.evaluator import (
    CODES,
    Attribute,
    CertificateFacts,
    Expectation,
    PolicyEvidence,
    PolicyInput,
    RuleName,
    capture,
    declared_time,
    evaluate,
)
from signport_engine.policies.icp_brasil.registry import (
    ADBE_REVOCATION_OID,
    CONTENT_TYPE_OID,
    MESSAGE_DIGEST_OID,
    REGISTRY,
    ROOT_V2,
    ROOT_V5,
    ROOT_V12,
    SHA256_OID,
    SIG_POLICY_ID_OID,
    SIGNER_LOCATION_OID,
    SIGNING_CERTIFICATE_OID,
    SIGNING_CERTIFICATE_V2_OID,
    SIGNING_TIME_OID,
    SignaturePolicy,
    Support,
    by_oid,
    policy_identifier,
    registry_sha256,
)
from signport_engine.policies.icp_brasil.state import ContextStatus, PolicyContext
from signport_engine.validation.checks import Check, CheckStatus


def _entry(policy_oid: str) -> SignaturePolicy:
    found = by_oid(policy_oid)
    assert found is not None
    return found


P13 = _entry("2.16.76.1.7.1.11.1.3")
P12 = _entry("2.16.76.1.7.1.11.1.2")
P11 = _entry("2.16.76.1.7.1.11.1.1")
P10 = _entry("2.16.76.1.7.1.11.1")
assert P12 is not None
assert P11 is not None
assert P10 is not None

SHA512_OID = "2.16.840.1.101.3.4.2.3"
SHA384_OID = "2.16.840.1.101.3.4.2.2"
SHA1_OID = "1.3.14.3.2.26"
SHA256_RSA = "1.2.840.113549.1.1.11"
SHA512_RSA = "1.2.840.113549.1.1.13"
SHA1_RSA = "1.2.840.113549.1.1.5"
RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
ID_DATA = "1.2.840.113549.1.7.1"
SPURI = "1.2.840.113549.1.9.16.5.1"
SPUSERNOTICE = "1.2.840.113549.1.9.16.5.2"

PASSED = CheckStatus.PASSED
FAILED = CheckStatus.FAILED
INDET = CheckStatus.INDETERMINATE
NA = CheckStatus.NOT_APPLICABLE


# ------------------------------------------------------------------ DER helpers
def pdf_date(value: dt.datetime) -> str:
    return value.astimezone(dt.UTC).strftime("D:%Y%m%d%H%M%S+00'00'")


def alg(oid_text: str, *, null: bool = False) -> bytes:
    return seq(oid(oid_text), *([b"\x05\x00"] if null else []))


def spuri_qualifier(url: str = P13.url) -> bytes:
    return seq(oid(SPURI), tlv(0x16, url.encode()))


def policy_value(
    policy_oid: str = P13.oid,
    *,
    hash_value: bytes = bytes.fromhex(P13.internal_hash),
    hash_alg: bytes | None = None,
    qualifiers: Sequence[bytes] | None = (),
) -> bytes:
    """A SignaturePolicyIdentifier value. ``qualifiers=()`` is the single spuri of the registry."""
    quals = [spuri_qualifier()] if qualifiers == () else list(qualifiers or ())
    parts = [oid(policy_oid), seq(hash_alg or alg(SHA256_OID), octet(hash_value))]
    if qualifiers is not None:
        parts.append(seq(*quals))
    return seq(*parts)


def signing_certificate_v2(
    signer_der: bytes,
    *,
    hash_alg: bytes | None = None,
    cert_hash: bytes | None = None,
    issuer_serial: bytes | str | None = "signer",
    count: int = 1,
) -> bytes:
    cert = x509.load_der_x509_certificate(signer_der)
    digest = cert_hash if cert_hash is not None else hashlib.sha256(signer_der).digest()
    parts: list[bytes] = [hash_alg] if hash_alg else []
    parts.append(octet(digest))
    if issuer_serial == "signer":
        names = seq(tlv(0xA4, cert.issuer.public_bytes()))
        parts.append(seq(names, core.Integer(cert.serial_number).dump()))
    elif isinstance(issuer_serial, bytes):
        parts.append(issuer_serial)
    return seq(seq(*[seq(*parts)] * count))


def signed_attributes(signer_der: bytes, policy: bytes | None = None) -> tuple[Attribute, ...]:
    return (
        Attribute(CONTENT_TYPE_OID, (core.ObjectIdentifier(ID_DATA).dump(),)),
        Attribute(MESSAGE_DIGEST_OID, (core.OctetString(bytes(32)).dump(),)),
        Attribute(SIGNING_CERTIFICATE_V2_OID, (signing_certificate_v2(signer_der),)),
        Attribute(SIG_POLICY_ID_OID, (policy or policy_identifier(P13).dump(),)),
    )


def lpa_context(
    *items: LpaItem,
    revocations: tuple[tuple[str, dt.datetime], ...] = (),
    status: ContextStatus = ContextStatus.AVAILABLE,
    reason: str = "POLICY_CONTEXT_AVAILABLE",
    with_lpa: bool = True,
) -> PolicyContext:
    lpa = parse_lpa(synthetic_lpa(list(items), NOW + dt.timedelta(days=30)))
    acceptance = LpaAcceptance(
        sequence=1,
        lpa_sha256=lpa.sha256,
        next_update=lpa.next_update,
        bundle_manifest_sha256="0" * 64,
        signer_certificate_sha256="1" * 64,
        registry_sha256=registry_sha256(REGISTRY),
        accepted_at=NOW,
        revocations=revocations,
    )
    return PolicyContext(status, reason, acceptance, None, lpa if with_lpa else None)


def listed(policy: SignaturePolicy, *, revoked_at: dt.datetime | None = None) -> LpaItem:
    return LpaItem(policy.oid, policy.signing_period, policy.file_sha256, revoked_at)


# ------------------------------------------------------------------ the case under test
@dataclasses.dataclass(frozen=True)
class Case:
    data: PolicyInput
    facts: CertificateFacts
    expectation: Expectation | None
    context: PolicyContext | None
    tref: dt.datetime
    registry: tuple[SignaturePolicy, ...] = REGISTRY

    def run(self) -> PolicyEvidence:
        return evaluate(
            self.data,
            certificate=self.facts,
            expectation=self.expectation,
            context=self.context,
            tref=self.tref,
            registry=self.registry,
        )

    def data_with(self, **changes: Any) -> "Case":
        return dataclasses.replace(self, data=dataclasses.replace(self.data, **changes))

    def facts_with(self, **changes: Any) -> "Case":
        return dataclasses.replace(self, facts=dataclasses.replace(self.facts, **changes))

    def with_(self, **changes: Any) -> "Case":
        return dataclasses.replace(self, **changes)

    def attrs(self) -> tuple[Attribute, ...]:
        assert self.data.attributes is not None
        return self.data.attributes

    def put(self, *attributes: Attribute) -> "Case":
        """Replace the attributes of the given types (or add them)."""
        kept = tuple(a for a in self.attrs() if a.oid not in {x.oid for x in attributes})
        return self.data_with(attributes=(*kept, *attributes))

    def add(self, *attributes: Attribute) -> "Case":
        return self.data_with(attributes=(*self.attrs(), *attributes))

    def drop(self, *oids: str) -> "Case":
        return self.data_with(attributes=tuple(a for a in self.attrs() if a.oid not in oids))

    def policy(self, value: bytes) -> "Case":
        return self.put(Attribute(SIG_POLICY_ID_OID, (value,)))

    def dictionary_with(self, **entries: str) -> "Case":
        merged = {**(self.data.dictionary or {}), **{f"/{k}": v for k, v in entries.items()}}
        return self.data_with(dictionary=merged)

    def signer(self, issued_or_der: Issued | bytes, *, algorithm: str | None = None) -> "Case":
        der = issued_or_der if isinstance(issued_or_der, bytes) else issued_or_der.der
        case = self.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (signing_certificate_v2(der),)))
        case = case.data_with(signer_certificate=der, certificates=(der, *case.data.certificates[1:]))
        return case.data_with(signature_algorithm=algorithm) if algorithm else case


@pytest.fixture(scope="module")
def good(pki: LabPki) -> Case:
    der = pki.signer.der
    data = PolicyInput(
        attributes=signed_attributes(der),
        signature_algorithm=SHA256_RSA,
        digest_algorithm=SHA256_OID,
        signer_certificate=der,
        certificates=(der, pki.intermediate.der),
        dictionary={
            "/Filter": "/" + P13.pdf_filter,
            "/SubFilter": "/" + P13.pdf_subfilter,
            "/M": pdf_date(NOW - dt.timedelta(hours=1)),
        },
    )
    return Case(
        data=data,
        facts=CertificateFacts(Check.passed(), ROOT_V5),
        expectation=None,
        context=lpa_context(listed(P13)),
        tref=NOW,
    )


def rule(evidence: PolicyEvidence, name: RuleName) -> Check:
    found = [r.check for r in evidence.rules if r.rule is name]
    assert len(found) == 1, f"rule {name} present {len(found)} times"
    return found[0]


def shape(check: Check) -> tuple[CheckStatus, str | None]:
    return check.status, check.code


def assert_only(evidence: PolicyEvidence, name: RuleName, status: CheckStatus, code: str | None) -> None:
    """``name`` has the given result, it is the policy dimension, and every other rule passed."""
    assert shape(rule(evidence, name)) == (status, code)
    assert shape(evidence.check) == (status, code)
    assert all(r.check.status is PASSED for r in evidence.rules if r.rule is not name)


def emitted_codes(evidence: PolicyEvidence) -> set[str]:
    codes = {r.check.code for r in evidence.rules if r.check.code}
    return codes | ({evidence.check.code} if evidence.check.code else set())


# ------------------------------------------------------------------ baseline and aggregate
def test_registry_value_helper_matches_the_registry_identifier() -> None:
    assert policy_value() == policy_identifier(P13).dump()


def test_fully_correct_input_passes_with_every_rule_passed(good: Case) -> None:
    evidence = good.run()
    assert evidence.check == Check.passed()
    assert [r.rule for r in evidence.rules] == [
        RuleName.POLICY_HASH,
        RuleName.ATTRIBUTES,
        RuleName.SIGNING_CERTIFICATE,
        RuleName.DICTIONARY,
        RuleName.ALGORITHM,
        RuleName.CERTIFICATE_PROFILE,
        RuleName.TRUST_ANCHOR,
        RuleName.POLICY_LIST,
        RuleName.PERIOD,
        RuleName.DECLARED_TIME,
    ]
    assert all(r.check == Check.passed() for r in evidence.rules)
    assert evidence.diagnostics == ("eku-absent",)  # the lab signer carries no EKU
    assert (evidence.policy_oid, evidence.policy_internal_id, evidence.policy_version) == (
        P13.oid,
        P13.internal_id,
        "1.3",
    )
    assert evidence.registry_sha256 == registry_sha256(REGISTRY)


def test_expected_policy_matching_the_contract_passes(good: Case) -> None:
    assert good.with_(expectation=Expectation("icpbr-pades-rb")).run().check == Check.passed()


@pytest.mark.parametrize("anchor", [ROOT_V5, ROOT_V12])
def test_both_policy_anchors_pass(good: Case, anchor: str) -> None:
    assert good.facts_with(anchor_sha256=anchor).run().check == Check.passed()


def test_registry_none_reads_the_current_basis_not_the_official_registry(good: Case) -> None:
    # the autouse synthetic basis has no official 1.3 entry: the same input is an unknown OID
    evidence = evaluate(
        good.data,
        certificate=good.facts,
        expectation=None,
        context=good.context,
        tref=good.tref,
    )
    assert shape(evidence.check) == (INDET, ev.POLICY_UNKNOWN)
    assert good.run().check == Check.passed()


def test_aggregate_is_first_failed_rule_even_after_an_indeterminate_one(good: Case) -> None:
    case = good.add(Attribute("1.2.3.4.5", (core.Integer(1).dump(),))).facts_with(anchor_sha256="0" * 64)
    evidence = case.run()
    assert shape(rule(evidence, RuleName.ATTRIBUTES)) == (INDET, ev.POLICY_ATTRIBUTE_UNEXPECTED)
    assert shape(evidence.check) == (FAILED, ev.POLICY_TRUST_ANCHOR_NOT_ALLOWED)


def test_aggregate_with_two_failed_rules_is_the_first_in_evaluation_order(good: Case) -> None:
    case = good.policy(policy_value(hash_value=bytes(32))).facts_with(anchor_sha256="0" * 64)
    evidence = case.run()
    failed = [r.check.code for r in evidence.rules if r.check.status is FAILED]
    assert failed == [ev.POLICY_HASH_MISMATCH, ev.POLICY_TRUST_ANCHOR_NOT_ALLOWED]
    assert evidence.check.code == ev.POLICY_HASH_MISMATCH


def test_aggregate_with_two_indeterminate_rules_is_the_first(good: Case) -> None:
    case = good.add(Attribute("1.2.3.4.5", (core.Integer(1).dump(),))).facts_with(anchor_sha256=None)
    evidence = case.run()
    assert shape(evidence.check) == (INDET, ev.POLICY_ATTRIBUTE_UNEXPECTED)
    assert shape(rule(evidence, RuleName.TRUST_ANCHOR)) == (INDET, ev.POLICY_TRUST_NOT_EVALUATED)


# ------------------------------------------------------------------ identifier / support
def test_absent_policy_is_not_applicable(good: Case) -> None:
    evidence = good.drop(SIG_POLICY_ID_OID).run()
    assert shape(evidence.check) == (NA, ev.POLICY_ABSENT)
    assert evidence.policy_oid is None
    assert evidence.policy_internal_id is None
    assert [r.rule for r in evidence.rules] == [RuleName.IDENTIFIER]


def test_absent_policy_with_expectation_fails(good: Case) -> None:
    evidence = good.drop(SIG_POLICY_ID_OID).with_(expectation=Expectation("icpbr-pades-rb")).run()
    assert shape(evidence.check) == (FAILED, ev.POLICY_EXPECTED_ABSENT)


def test_unreadable_attributes_are_indeterminate(good: Case) -> None:
    evidence = good.data_with(attributes=None).run()
    assert shape(evidence.check) == (INDET, ev.POLICY_STRUCTURE_NOT_EVALUATED)
    assert evidence.registry_sha256 == registry_sha256(REGISTRY)


@pytest.mark.parametrize(
    "policy_oid",
    [
        "2.16.76.1.7.1.11.1.99",  # unknown sibling
        "2.16.76.1.7.1.11.1.3.1",  # extension of the 1.3 OID: exact match only (M-C03)
        "2.16.76.1.7.1.11.1.3.0",
        "2.16.76.1.7.1.11.1.30",  # string prefix but a different arc
        "2.16.76.1.7.1.12.1",
        "2.16.76.1.7.1.11",  # a prefix of the 1.3 OID
        "2.16.76.1.7.1.11.1.4",
    ],
)
def test_unknown_oid_under_the_icp_brasil_arc_is_indeterminate(good: Case, policy_oid: str) -> None:
    evidence = good.policy(policy_value(policy_oid)).run()
    assert shape(evidence.check) == (INDET, ev.POLICY_UNKNOWN)
    assert evidence.policy_oid == policy_oid
    assert evidence.policy_internal_id is None
    assert evidence.policy_version is None


@pytest.mark.parametrize(
    "policy_oid", ["2.999.7.1.11.1.3", "1.2.840.113549.1.9.16.1.1", "2.16.76.1.3.1", "2.16.76.2.7.1"]
)
def test_declared_foreign_oid_is_indeterminate_never_not_applicable(good: Case, policy_oid: str) -> None:
    # E7C-REV-03: a declared policy that is not evaluated never reads as "not applicable".
    evidence = good.policy(policy_value(policy_oid)).run()
    assert shape(evidence.check) == (INDET, ev.POLICY_UNKNOWN)
    assert [r.rule for r in evidence.rules] == [RuleName.IDENTIFIER]


def test_unknown_oid_with_an_expectation_is_unexpected(good: Case) -> None:
    case = good.with_(expectation=Expectation("icpbr-pades-rb"))
    for policy_oid in ("2.16.76.1.7.1.11.1.3.1", "2.999.1"):
        evidence = case.policy(policy_value(policy_oid)).run()
        assert shape(evidence.check) == (FAILED, ev.POLICY_UNEXPECTED)
        assert [r.rule for r in evidence.rules] == [RuleName.EXPECTED]


@pytest.mark.parametrize("contract_id", ["icpbr-pades-other", ""])
def test_expectation_for_another_contract_is_unexpected(good: Case, contract_id: str) -> None:
    evidence = good.with_(expectation=Expectation(contract_id)).run()
    assert shape(evidence.check) == (FAILED, ev.POLICY_UNEXPECTED)
    assert evidence.policy_oid == P13.oid


def test_expectation_with_a_policy_without_contract_is_unexpected(good: Case) -> None:
    case = good.policy(policy_identifier(P12).dump()).with_(expectation=Expectation("icpbr-pades-rb"))
    assert shape(case.run().check) == (FAILED, ev.POLICY_UNEXPECTED)


@pytest.mark.parametrize("policy", [P10, P11], ids=["1.0", "1.1"])
def test_not_implemented_policies_never_pass(good: Case, policy: SignaturePolicy) -> None:
    contexts = [good.context, None, lpa_context(listed(policy)), lpa_context(listed(P13))]
    for context in contexts:
        evidence = good.policy(policy_identifier(policy).dump()).with_(context=context).run()
        assert shape(evidence.check) == (INDET, ev.POLICY_NOT_IMPLEMENTED)  # M-C08
        assert [r.rule for r in evidence.rules] == [RuleName.SUPPORT]
        assert evidence.policy_internal_id == policy.internal_id


def test_policy_1_2_is_recognized_but_not_implemented(good: Case) -> None:
    case = good.policy(policy_identifier(P12).dump()).with_(context=lpa_context(listed(P12)))
    assert shape(case.run().check) == (INDET, ev.POLICY_NOT_IMPLEMENTED)


def test_policy_1_2_revoked_in_the_lpa_is_revoked(good: Case) -> None:
    revoked = dt.datetime(2025, 7, 23, tzinfo=dt.UTC)
    case = good.policy(policy_identifier(P12).dump()).with_(
        context=lpa_context(listed(P12, revoked_at=revoked))
    )
    evidence = case.run()
    assert shape(evidence.check) == (INDET, ev.POLICY_REVOKED)  # M-C09
    assert evidence.policy_internal_id == P12.internal_id


def test_policy_1_2_revocation_after_tref_is_not_yet_a_revocation(good: Case) -> None:
    future = NOW + dt.timedelta(days=1)
    case = good.policy(policy_identifier(P12).dump()).with_(
        context=lpa_context(listed(P12, revoked_at=future))
    )
    assert shape(case.run().check) == (INDET, ev.POLICY_NOT_IMPLEMENTED)


def test_policy_1_2_revoked_only_in_the_acceptance_history_is_revoked(good: Case) -> None:
    other = LpaItem("2.999.1", P13.signing_period, "ab" * 32)
    context = lpa_context(other, revocations=((P12.oid, NOW - dt.timedelta(days=1)),))
    case = good.policy(policy_identifier(P12).dump()).with_(context=context)
    assert shape(case.run().check) == (INDET, ev.POLICY_REVOKED)


def test_non_pades_entry_is_a_format_mismatch(good: Case) -> None:
    cades = dataclasses.replace(P13, format="CAdES")
    evidence = good.with_(registry=(cades,)).run()
    assert shape(evidence.check) == (FAILED, ev.POLICY_FORMAT_MISMATCH)
    assert [r.rule for r in evidence.rules] == [RuleName.FORMAT]


# ------------------------------------------------------------------ sigPolicyId structure
def test_duplicated_sig_policy_id_attribute_is_invalid(good: Case) -> None:
    value = policy_identifier(P13).dump()
    evidence = good.add(Attribute(SIG_POLICY_ID_OID, (value,))).run()  # M-C04
    assert shape(evidence.check) == (FAILED, ev.POLICY_ATTRIBUTE_INVALID)
    assert evidence.policy_oid is None


def test_multi_valued_sig_policy_id_is_invalid(good: Case) -> None:
    value = policy_identifier(P13).dump()
    assert shape(good.put(Attribute(SIG_POLICY_ID_OID, (value, value))).run().check) == (
        FAILED,
        ev.POLICY_ATTRIBUTE_INVALID,
    )
    assert shape(good.put(Attribute(SIG_POLICY_ID_OID, ())).run().check) == (
        FAILED,
        ev.POLICY_ATTRIBUTE_INVALID,
    )


@pytest.mark.parametrize(
    "value",
    [
        b"\x05\x00",  # signaturePolicyImplied: no explicit policy
        b"\x30\x03\x06",  # truncated
        b"",
        policy_value() + b"\x00",  # trailing data
        seq(oid(P13.oid)),  # no hash
        seq(oid(P13.oid), seq(alg(SHA256_OID), core.Integer(1).dump())),  # hash is not an octet string
    ],
    ids=["implied", "truncated", "empty", "trailing", "no-hash", "bad-hash-type"],
)
def test_malformed_or_implied_sig_policy_id_is_invalid(good: Case, value: bytes) -> None:
    for expectation in (None, Expectation("icpbr-pades-rb")):
        evidence = good.policy(value).with_(expectation=expectation).run()
        assert shape(evidence.check) == (FAILED, ev.POLICY_ATTRIBUTE_INVALID)


def test_non_minimal_length_sig_policy_id_is_invalid_though_it_decodes(good: Case) -> None:
    valid = policy_value()
    assert valid[1] == 0x81  # minimal long form, one length octet
    ber = b"\x30\x82\x00" + valid[2:]  # same length with a superfluous leading zero octet
    for expectation in (None, Expectation("icpbr-pades-rb")):
        evidence = good.policy(ber).with_(expectation=expectation).run()  # M-N16
        assert shape(evidence.check) == (FAILED, ev.POLICY_ATTRIBUTE_INVALID)
    assert good.policy(valid).run().check == Check.passed()


# ------------------------------------------------------------------ policy hash
def test_policy_file_hash_is_a_mismatch_with_a_diagnostic(good: Case) -> None:
    value = policy_value(hash_value=bytes.fromhex(P13.file_sha256))
    evidence = good.policy(value).run()  # M-C02
    assert_only(evidence, RuleName.POLICY_HASH, FAILED, ev.POLICY_HASH_MISMATCH)
    assert evidence.diagnostics == ("policy-file-hash-used", "eku-absent")


@pytest.mark.parametrize("hash_value", [bytes(32), b"\x01" * 32, bytes.fromhex(P13.internal_hash)[:-1], b""])
def test_wrong_policy_hash_is_a_mismatch_without_the_file_hash_diagnostic(
    good: Case, hash_value: bytes
) -> None:
    evidence = good.policy(policy_value(hash_value=hash_value)).run()  # M-C01
    assert_only(evidence, RuleName.POLICY_HASH, FAILED, ev.POLICY_HASH_MISMATCH)
    assert evidence.diagnostics == ("eku-absent",)


def test_the_internal_hash_of_another_entry_is_a_mismatch(good: Case) -> None:
    evidence = good.policy(policy_value(hash_value=bytes.fromhex(P12.internal_hash))).run()
    assert_only(evidence, RuleName.POLICY_HASH, FAILED, ev.POLICY_HASH_MISMATCH)


@pytest.mark.parametrize("hash_oid", [SHA512_OID, SHA384_OID, SHA1_OID])
@pytest.mark.parametrize("null", [False, True])
def test_hash_algorithm_other_than_sha256_is_invalid(good: Case, hash_oid: str, null: bool) -> None:
    evidence = good.policy(policy_value(hash_alg=alg(hash_oid, null=null))).run()
    assert_only(evidence, RuleName.POLICY_HASH, FAILED, ev.POLICY_HASH_ALGORITHM_INVALID)


def test_null_hash_parameters_are_only_a_diagnostic(good: Case) -> None:
    evidence = good.policy(policy_value(hash_alg=alg(SHA256_OID, null=True))).run()
    assert evidence.check == Check.passed()
    assert evidence.diagnostics == ("policy-hash-parameters-null", "eku-absent")


def test_null_parameters_do_not_hide_a_wrong_hash(good: Case) -> None:
    evidence = good.policy(policy_value(hash_alg=alg(SHA256_OID, null=True), hash_value=bytes(32))).run()
    assert shape(evidence.check) == (FAILED, ev.POLICY_HASH_MISMATCH)
    assert evidence.diagnostics == ("policy-hash-parameters-null", "eku-absent")


@pytest.mark.parametrize(
    "qualifiers",
    [
        [spuri_qualifier(), spuri_qualifier()],
        [spuri_qualifier(), seq(oid(SPUSERNOTICE), seq())],
        [seq(oid(SPUSERNOTICE), seq())],
        [seq(oid("1.2.3.4"), seq())],
    ],
    ids=["two-spuri", "spuri-and-notice", "notice-only", "foreign-qualifier"],
)
def test_qualifiers_other_than_a_single_spuri_are_invalid(good: Case, qualifiers: list[bytes]) -> None:
    evidence = good.policy(policy_value(qualifiers=qualifiers)).run()
    assert_only(evidence, RuleName.POLICY_HASH, FAILED, ev.POLICY_ATTRIBUTE_INVALID)


@pytest.mark.parametrize("qualifiers", [None, [spuri_qualifier("http://example.invalid/pa.der")]])
def test_absent_or_other_url_spuri_is_accepted(good: Case, qualifiers: list[bytes] | None) -> None:
    assert good.policy(policy_value(qualifiers=qualifiers)).run().check == Check.passed()


# ------------------------------------------------------------------ signed attributes
@pytest.mark.parametrize("oid_text", [CONTENT_TYPE_OID, MESSAGE_DIGEST_OID, SIGNING_CERTIFICATE_V2_OID])
def test_missing_mandatory_attribute_fails(good: Case, oid_text: str) -> None:
    evidence = good.drop(oid_text).run()
    assert shape(rule(evidence, RuleName.ATTRIBUTES)) == (FAILED, ev.POLICY_ATTRIBUTE_MISSING)
    assert evidence.check.status is FAILED


@pytest.mark.parametrize(
    "oid_text",
    [SIGNING_TIME_OID, SIGNING_CERTIFICATE_OID, SIGNER_LOCATION_OID, ADBE_REVOCATION_OID],
    ids=["signingTime", "signingCertificate-v1", "signerLocation", "adbe-revocation"],
)
def test_forbidden_attribute_fails(good: Case, oid_text: str) -> None:
    evidence = good.add(Attribute(oid_text, (core.Null().dump(),))).run()  # M-C05
    assert_only(evidence, RuleName.ATTRIBUTES, FAILED, ev.POLICY_ATTRIBUTE_FORBIDDEN)


def test_unforeseen_attribute_is_indeterminate_never_passed(good: Case) -> None:
    evidence = good.add(Attribute("1.2.840.113549.1.9.25.3", (core.Integer(1).dump(),))).run()
    assert_only(evidence, RuleName.ATTRIBUTES, INDET, ev.POLICY_ATTRIBUTE_UNEXPECTED)


def test_forbidden_attribute_outranks_an_unforeseen_one(good: Case) -> None:
    case = good.add(
        Attribute("1.2.3.4", (core.Null().dump(),)), Attribute(SIGNING_TIME_OID, (core.Null().dump(),))
    )
    assert shape(rule(case.run(), RuleName.ATTRIBUTES)) == (FAILED, ev.POLICY_ATTRIBUTE_FORBIDDEN)


@pytest.mark.parametrize(
    "content_type",
    [
        core.ObjectIdentifier("1.2.840.113549.1.7.2").dump(),  # signedData, not id-data
        core.ObjectIdentifier(ID_DATA).dump() + b"\x00",
        b"\x04\x00",
        b"\xff",
    ],
    ids=["not-id-data", "trailing", "not-an-oid", "garbage"],
)
def test_content_type_must_be_id_data(good: Case, content_type: bytes) -> None:
    evidence = good.put(Attribute(CONTENT_TYPE_OID, (content_type,))).run()
    assert_only(evidence, RuleName.ATTRIBUTES, FAILED, ev.POLICY_ATTRIBUTE_INVALID)


def test_duplicated_or_multi_valued_attribute_is_invalid(good: Case) -> None:
    digest = core.OctetString(bytes(32)).dump()
    duplicated = good.add(Attribute(MESSAGE_DIGEST_OID, (digest,)))
    multi = good.put(Attribute(MESSAGE_DIGEST_OID, (digest, digest)))
    empty = good.put(Attribute(MESSAGE_DIGEST_OID, ()))
    for case in (duplicated, multi, empty):
        assert shape(rule(case.run(), RuleName.ATTRIBUTES)) == (FAILED, ev.POLICY_ATTRIBUTE_INVALID)


# ------------------------------------------------------------------ signingCertificateV2
def test_two_references_in_signing_certificate_v2_are_invalid(good: Case, pki: LabPki) -> None:
    value = signing_certificate_v2(pki.signer.der, count=2)
    evidence = good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,))).run()
    assert_only(evidence, RuleName.SIGNING_CERTIFICATE, FAILED, ev.POLICY_SIGNING_CERTIFICATE_INVALID)


def test_wrong_signer_hash_is_invalid(good: Case, pki: LabPki) -> None:
    for wrong in (
        bytes(32),
        hashlib.sha256(pki.intermediate.der).digest(),
        hashlib.sha256(b"").digest()[:31],
    ):
        value = signing_certificate_v2(pki.signer.der, cert_hash=wrong)
        evidence = good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,))).run()
        assert_only(evidence, RuleName.SIGNING_CERTIFICATE, FAILED, ev.POLICY_SIGNING_CERTIFICATE_INVALID)


def test_unsupported_hash_algorithm_in_signing_certificate_v2_is_invalid(good: Case, pki: LabPki) -> None:
    value = signing_certificate_v2(pki.signer.der, hash_alg=alg(SHA1_OID))
    evidence = good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,))).run()
    assert_only(evidence, RuleName.SIGNING_CERTIFICATE, FAILED, ev.POLICY_SIGNING_CERTIFICATE_INVALID)


@pytest.mark.parametrize("hash_oid", [SHA256_OID, SHA384_OID, SHA512_OID])
def test_explicit_hash_algorithm_is_accepted_when_it_matches(good: Case, pki: LabPki, hash_oid: str) -> None:
    name = {SHA256_OID: "sha256", SHA384_OID: "sha384", SHA512_OID: "sha512"}[hash_oid]
    digest = hashlib.new(name, pki.signer.der).digest()
    value = signing_certificate_v2(pki.signer.der, hash_alg=alg(hash_oid), cert_hash=digest)
    assert good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,))).run().check == Check.passed()


def test_signing_certificate_v2_without_issuer_serial_is_accepted(good: Case, pki: LabPki) -> None:
    value = signing_certificate_v2(pki.signer.der, issuer_serial=None)
    assert good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,))).run().check == Check.passed()


def test_wrong_issuer_serial_is_invalid(good: Case, pki: LabPki) -> None:
    cert = pki.signer.cert
    issuer = cert.issuer.public_bytes()
    other_issuer = pki.root.cert.subject.public_bytes()
    one = tlv(0xA4, issuer)

    def issuer_serial(names: bytes, serial: int) -> bytes:
        return seq(seq(names), core.Integer(serial).dump())

    wrong = {
        "serial": issuer_serial(one, cert.serial_number + 1),
        "issuer": issuer_serial(tlv(0xA4, other_issuer), cert.serial_number),
        "two-names": seq(seq(one, one), core.Integer(cert.serial_number).dump()),
        "not-a-directory-name": issuer_serial(tlv(0x82, b"example.invalid"), cert.serial_number),
    }
    for name, value in wrong.items():
        attribute = signing_certificate_v2(pki.signer.der, issuer_serial=value)
        evidence = good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (attribute,))).run()
        assert shape(rule(evidence, RuleName.SIGNING_CERTIFICATE)) == (
            FAILED,
            ev.POLICY_SIGNING_CERTIFICATE_INVALID,
        ), name


@pytest.mark.parametrize(
    "value",
    [b"\x30\x01", b"\x05\x00", seq(seq(b"\x04\x00")), b""],
    ids=["truncated", "null", "bad-cert-id", "empty"],
)
def test_malformed_signing_certificate_v2_is_invalid(good: Case, value: bytes) -> None:
    evidence = good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,))).run()
    assert shape(rule(evidence, RuleName.SIGNING_CERTIFICATE)) == (FAILED, ev.POLICY_ATTRIBUTE_INVALID)


def test_duplicated_or_multi_valued_signing_certificate_v2_is_invalid(good: Case, pki: LabPki) -> None:
    value = signing_certificate_v2(pki.signer.der)
    evidence = good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value, value))).run()
    assert shape(rule(evidence, RuleName.SIGNING_CERTIFICATE)) == (FAILED, ev.POLICY_ATTRIBUTE_INVALID)


def test_signing_certificate_v2_for_another_certificate_is_invalid(good: Case, pki: LabPki) -> None:
    value = signing_certificate_v2(pki.other_signer.der)
    evidence = good.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,))).run()
    assert_only(evidence, RuleName.SIGNING_CERTIFICATE, FAILED, ev.POLICY_SIGNING_CERTIFICATE_INVALID)


# ------------------------------------------------------------------ signer certificate presence
def test_signer_absent_from_the_certificates_fails(good: Case, pki: LabPki) -> None:
    for certificates in ((), (pki.intermediate.der,), (pki.other_signer.der, pki.intermediate.der)):
        evidence = good.data_with(certificates=certificates).run()
        assert shape(rule(evidence, RuleName.SIGNING_CERTIFICATE)) == (
            FAILED,
            ev.POLICY_SIGNER_CERTIFICATE_ABSENT,
        )
        assert evidence.check.status is FAILED
        present = {r.rule for r in evidence.rules}
        assert RuleName.ALGORITHM in present  # the signer itself decoded: key rules still run


def test_no_signer_certificate_skips_the_certificate_rules(good: Case) -> None:
    for signer in (None, b"not a certificate", b"\x30\x00"):
        evidence = good.data_with(signer_certificate=signer).run()
        assert shape(rule(evidence, RuleName.SIGNING_CERTIFICATE)) == (
            FAILED,
            ev.POLICY_SIGNER_CERTIFICATE_ABSENT,
        )
        present = {r.rule for r in evidence.rules}
        assert not present & {RuleName.ALGORITHM, RuleName.CERTIFICATE_PROFILE, RuleName.DECLARED_TIME}
        assert {RuleName.TRUST_ANCHOR, RuleName.POLICY_LIST, RuleName.PERIOD} <= present
        assert evidence.check.status is FAILED


# ------------------------------------------------------------------ signature dictionary
def test_missing_dictionary_is_not_evaluated(good: Case) -> None:
    evidence = good.data_with(dictionary=None).run()
    assert shape(rule(evidence, RuleName.DICTIONARY)) == (INDET, ev.POLICY_STRUCTURE_NOT_EVALUATED)
    assert shape(rule(evidence, RuleName.DECLARED_TIME)) == (INDET, ev.POLICY_STRUCTURE_NOT_EVALUATED)
    assert shape(evidence.check) == (INDET, ev.POLICY_STRUCTURE_NOT_EVALUATED)


@pytest.mark.parametrize(
    "filter_value",
    ["/Adobe.PPKLite", "/PBAD_PAdES ", "PBAD_PAdES", "/pbad_pades", "/", ""],
    ids=["adobe", "trailing-space", "no-slash", "case", "bare-slash", "empty"],
)
def test_wrong_filter_is_a_dictionary_mismatch(good: Case, filter_value: str) -> None:
    evidence = good.dictionary_with(Filter=filter_value).run()  # M-C06
    assert_only(evidence, RuleName.DICTIONARY, FAILED, ev.POLICY_DICTIONARY_MISMATCH)


@pytest.mark.parametrize(
    "subfilter",
    ["/ETSI.CAdES.detached", "/adbe.pkcs7.detached", "/PBAD.PAdES ", "PBAD.PAdES", "/PBAD_PAdES", ""],
)
def test_wrong_subfilter_is_a_dictionary_mismatch(good: Case, subfilter: str) -> None:
    evidence = good.dictionary_with(SubFilter=subfilter).run()
    assert_only(evidence, RuleName.DICTIONARY, FAILED, ev.POLICY_DICTIONARY_MISMATCH)


@pytest.mark.parametrize("missing", ["/Filter", "/SubFilter"])
def test_missing_filter_entries_are_a_dictionary_mismatch(good: Case, missing: str) -> None:
    assert good.data.dictionary is not None
    entries = {k: v for k, v in good.data.dictionary.items() if k != missing}
    assert_only(
        good.data_with(dictionary=entries).run(), RuleName.DICTIONARY, FAILED, ev.POLICY_DICTIONARY_MISMATCH
    )


def test_published_trailing_space_values_of_1_2_are_matched_exactly(good: Case) -> None:
    # 1.2 is not validated by this build; a validating clone shows the exact-value comparison
    clone = dataclasses.replace(P12, support=frozenset({Support.VALIDATION}), contract_id="icpbr-pades-rb")
    case = (
        good.with_(registry=(clone,), context=lpa_context(listed(P12)))
        .policy(policy_identifier(clone).dump())
        .dictionary_with(Filter="PBAD_PAdES ", SubFilter="PBAD.PAdES ")
    )
    case = case.dictionary_with()  # keep /M
    entries = {**(case.data.dictionary or {}), "/Filter": "/PBAD_PAdES ", "/SubFilter": "/PBAD.PAdES "}
    assert rule(case.data_with(dictionary=entries).run(), RuleName.DICTIONARY) == Check.passed()
    plain = {**entries, "/Filter": "/PBAD_PAdES", "/SubFilter": "/PBAD.PAdES"}
    assert shape(rule(case.data_with(dictionary=plain).run(), RuleName.DICTIONARY)) == (
        FAILED,
        ev.POLICY_DICTIONARY_MISMATCH,
    )


@pytest.mark.parametrize("entry", ["/Cert", "/R", "/Prop_AuthType"])
def test_forbidden_dictionary_entries_fail(good: Case, entry: str) -> None:
    evidence = good.data_with(forbidden_entries=(entry,)).run()
    assert_only(evidence, RuleName.DICTIONARY, FAILED, ev.POLICY_DICTIONARY_FORBIDDEN)


def test_filter_mismatch_outranks_forbidden_entries(good: Case) -> None:
    evidence = good.dictionary_with(Filter="/Adobe.PPKLite").data_with(forbidden_entries=("/Cert",)).run()
    assert shape(rule(evidence, RuleName.DICTIONARY)) == (FAILED, ev.POLICY_DICTIONARY_MISMATCH)


def test_reference_is_not_a_forbidden_entry() -> None:
    assert ev.FORBIDDEN_DICTIONARY_ENTRIES == ("/Cert", "/R", "/Prop_AuthType")
    assert "/Reference" not in ev.FORBIDDEN_DICTIONARY_ENTRIES


# ------------------------------------------------------------------ algorithm
@pytest.mark.parametrize(
    ("signature", "digest"),
    [
        (SHA256_RSA, SHA256_OID),
        (SHA512_RSA, SHA512_OID),
        (RSA_ENCRYPTION, SHA256_OID),
        (RSA_ENCRYPTION, SHA512_OID),
    ],
    ids=["sha256WithRSA", "sha512WithRSA", "rsaEncryption+sha256", "rsaEncryption+sha512"],
)
def test_allowed_rsa_algorithms_pass(good: Case, signature: str, digest: str) -> None:
    evidence = good.data_with(signature_algorithm=signature, digest_algorithm=digest).run()
    assert rule(evidence, RuleName.ALGORITHM) == Check.passed()


@pytest.mark.parametrize(
    ("signature", "digest"),
    [
        (SHA1_RSA, SHA1_OID),  # sha1WithRSA
        (SHA256_RSA, SHA512_OID),  # algorithm and digestAlgorithm disagree
        (SHA512_RSA, SHA256_OID),
        (RSA_ENCRYPTION, SHA384_OID),  # no allowed pair for this digest
        (RSA_ENCRYPTION, SHA1_OID),
        ("1.2.3.4.5", SHA256_OID),
        (None, SHA256_OID),
        (SHA256_RSA, None),
    ],
)
def test_algorithms_the_policy_does_not_allow_fail(
    good: Case, signature: str | None, digest: str | None
) -> None:
    evidence = good.data_with(signature_algorithm=signature, digest_algorithm=digest).run()
    assert_only(evidence, RuleName.ALGORITHM, FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)


def test_rsa_key_below_the_minimum_fails(good: Case, pki: LabPki) -> None:
    weak = make_end_entity(pki.intermediate, "TITULAR SINTETICO FRACO", bits=1024)
    evidence = good.signer(weak).run()
    assert_only(evidence, RuleName.ALGORITHM, FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)


def test_ecdsa_p256_is_allowed(good: Case, pki: LabPki) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(synthetic_name("TITULAR SINTETICO EC"))
        .issuer_name(pki.intermediate.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=10))
        .not_valid_after(NOW + dt.timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(pki.intermediate.key, hashes.SHA256())
    )
    case = good.signer(cert.public_bytes(Encoding.DER), algorithm=ECDSA_SHA256)
    assert rule(case.run(), RuleName.ALGORITHM) == Check.passed()
    # an RSA algorithm identifier does not fit a 256 bit EC key
    rsa_id = case.data_with(signature_algorithm=SHA256_RSA).run()
    assert shape(rule(rsa_id, RuleName.ALGORITHM)) == (FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)


def _cert_with_key(pki: LabPki, public_key: Any) -> bytes:
    return (
        x509.CertificateBuilder()
        .subject_name(synthetic_name("TITULAR SINTETICO CURVA"))
        .issuer_name(pki.intermediate.cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=10))
        .not_valid_after(NOW + dt.timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(pki.intermediate.key, hashes.SHA256())
        .public_bytes(Encoding.DER)
    )


ED25519, ED448 = "1.3.101.112", "1.3.101.113"
SHAKE256_OID = "2.16.840.1.101.3.4.2.12"
MD5_OID = "1.2.840.113549.2.5"


SHAKE256_LEN_OID = "2.16.840.1.101.3.4.2.18"
SHAKE256_512 = b"\x02\x02\x02\x00"  # INTEGER 512
SHAKE256_256 = b"\x02\x02\x01\x00"  # INTEGER 256
NULL = b"\x05\x00"
ED25519_PH, ED448_PH = "1.3.101.114", "1.3.101.115"


def _edwards_case(good: Case, pki: LabPki, family: str, oid_: str) -> Case:
    from cryptography.hazmat.primitives.asymmetric import ed448, ed25519

    key = ed25519.Ed25519PrivateKey.generate() if family == "ed25519" else ed448.Ed448PrivateKey.generate()
    return good.signer(_cert_with_key(pki, key.public_key()), algorithm=oid_)


@pytest.mark.parametrize(
    ("family", "oid_", "digest", "digest_params", "signature_params", "allowed"),
    [
        ("ed25519", ED25519, SHA512_OID, b"", b"", True),
        ("ed25519", ED25519, SHA512_OID, NULL, b"", False),  # E7C-REV-05: NULL params refused
        ("ed25519", ED25519, SHA512_OID, b"", NULL, False),  # signatureAlgorithm params present
        ("ed25519", ED25519, SHA1_OID, b"", b"", False),
        ("ed25519", ED25519, MD5_OID, b"", b"", False),
        ("ed25519", ED25519, SHA256_OID, b"", b"", False),
        ("ed25519", ED25519, SHAKE256_LEN_OID, SHAKE256_512, b"", False),
        ("ed448", ED448, SHAKE256_LEN_OID, SHAKE256_512, b"", True),
        ("ed448", ED448, SHAKE256_LEN_OID, SHAKE256_256, b"", False),  # length 256, not 512
        ("ed448", ED448, SHAKE256_LEN_OID, b"", b"", False),  # length parameter missing
        ("ed448", ED448, SHAKE256_LEN_OID, NULL, b"", False),
        ("ed448", ED448, SHAKE256_LEN_OID, SHAKE256_512, NULL, False),  # signatureAlgorithm params
        ("ed448", ED448, SHA512_OID, b"", b"", False),  # SHA-512 no longer paired with Ed448
        ("ed448", ED448, SHAKE256_OID, b"", b"", False),  # id-shake256 without length
        ("ed448", ED448, SHAKE256_OID, SHAKE256_512, b"", False),
        ("ed448", ED448, SHA1_OID, b"", b"", False),
        ("ed448", ED448, SHA256_OID, b"", b"", False),
    ],
)
def test_edwards_algorithms_are_paired_with_their_cms_digest_and_parameters(
    good: Case,
    pki: LabPki,
    family: str,
    oid_: str,
    digest: str,
    digest_params: bytes | None,
    signature_params: bytes | None,
    allowed: bool,
) -> None:
    case = _edwards_case(good, pki, family, oid_).data_with(
        digest_algorithm=digest, digest_parameters=digest_params, signature_parameters=signature_params
    )
    result = rule(case.run(), RuleName.ALGORITHM)
    assert shape(result) == ((PASSED, None) if allowed else (FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED))


@pytest.mark.parametrize(
    ("family", "oid_", "digest", "digest_params", "signature_params"),
    [
        ("ed25519", ED25519, SHA512_OID, None, None),
        ("ed25519", ED25519, SHA512_OID, b"", None),
        ("ed25519", ED25519, SHA512_OID, None, b""),
        ("ed448", ED448, SHAKE256_LEN_OID, SHAKE256_512, None),
        ("ed448", ED448, SHAKE256_LEN_OID, None, b""),
    ],
)
def test_edwards_parameters_not_captured_are_not_evaluable_never_absent(
    good: Case,
    pki: LabPki,
    family: str,
    oid_: str,
    digest: str,
    digest_params: bytes | None,
    signature_params: bytes | None,
) -> None:
    case = _edwards_case(good, pki, family, oid_).data_with(
        digest_algorithm=digest, digest_parameters=digest_params, signature_parameters=signature_params
    )
    evidence = case.run()
    assert shape(rule(evidence, RuleName.ALGORITHM)) == (INDET, ev.POLICY_ALGORITHM_UNSUPPORTED)
    assert evidence.check.status is not PASSED


@pytest.mark.parametrize(
    ("family", "oid_", "digest", "digest_params"),
    [
        ("ed25519", ED25519_PH, SHA512_OID, b""),
        ("ed448", ED448_PH, SHAKE256_LEN_OID, SHAKE256_512),
        ("ed25519", ED25519_PH, SHA256_OID, b""),  # whatever the digest: no CMS definition to judge
    ],
)
def test_edwards_prehash_algorithms_allowed_by_the_policy_are_not_evaluable(
    good: Case, pki: LabPki, family: str, oid_: str, digest: str, digest_params: bytes
) -> None:
    case = _edwards_case(good, pki, family, oid_).data_with(
        digest_algorithm=digest, digest_parameters=digest_params
    )
    evidence = case.run()
    assert shape(rule(evidence, RuleName.ALGORITHM)) == (INDET, ev.POLICY_ALGORITHM_UNSUPPORTED)
    assert shape(evidence.check) == (INDET, ev.POLICY_ALGORITHM_UNSUPPORTED)
    assert evidence.check.status is not PASSED


@pytest.mark.parametrize("oid_", [ED25519_PH, ED448_PH])
def test_edwards_prehash_algorithm_not_listed_by_the_policy_is_not_allowed(good: Case, oid_: str) -> None:
    narrowed = dataclasses.replace(
        P13, signature_algorithms=tuple(a for a in P13.signature_algorithms if a[0] != oid_)
    )
    case = good.with_(registry=(narrowed,)).data_with(signature_algorithm=oid_, digest_algorithm=SHA512_OID)
    assert shape(rule(case.run(), RuleName.ALGORITHM)) == (FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)


@pytest.mark.parametrize("oid_", [ED25519, ED448])
def test_edwards_algorithm_does_not_fit_an_rsa_or_ec_key(good: Case, oid_: str) -> None:
    digest = SHA512_OID if oid_ == ED25519 else SHAKE256_LEN_OID
    params = b"" if oid_ == ED25519 else SHAKE256_512
    case = good.data_with(  # the signer holds an RSA key
        signature_algorithm=oid_, digest_algorithm=digest, digest_parameters=params, signature_parameters=b""
    )
    assert shape(rule(case.run(), RuleName.ALGORITHM)) == (FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)


def test_ecdsa_algorithm_does_not_fit_an_rsa_key(good: Case) -> None:
    case = good.data_with(signature_algorithm=ECDSA_SHA256, digest_algorithm=SHA256_OID)
    assert shape(rule(case.run(), RuleName.ALGORITHM)) == (FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)  # M-N14


def test_rsa_algorithm_does_not_fit_an_ec_key(good: Case, pki: LabPki) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    case = good.signer(_cert_with_key(pki, key.public_key()), algorithm=SHA256_RSA)
    assert shape(rule(case.run(), RuleName.ALGORITHM)) == (FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)
    rsa_enc = case.data_with(signature_algorithm=RSA_ENCRYPTION)
    assert shape(rule(rsa_enc.run(), RuleName.ALGORITHM)) == (FAILED, ev.POLICY_ALGORITHM_NOT_ALLOWED)


# ------------------------------------------------------------------ certificate profile
def test_ca_certificate_is_not_an_end_entity_signer(good: Case, pki: LabPki) -> None:
    evidence = good.signer(pki.intermediate).run()
    assert shape(rule(evidence, RuleName.CERTIFICATE_PROFILE)) == (FAILED, ev.POLICY_CERTIFICATE_PROFILE)
    assert evidence.check.status is FAILED


@pytest.mark.parametrize(
    "key_usage", [Check.failed("KEY_USAGE_DENIED"), Check.indeterminate("KEY_USAGE_UNKNOWN")]
)
def test_key_usage_failure_makes_the_profile_indeterminate_only(good: Case, key_usage: Check) -> None:
    evidence = good.facts_with(key_usage=key_usage).run()
    assert_only(evidence, RuleName.CERTIFICATE_PROFILE, INDET, ev.POLICY_CERTIFICATE_PROFILE)


def test_ca_outranks_a_key_usage_failure(good: Case, pki: LabPki) -> None:
    case = good.signer(pki.intermediate).facts_with(key_usage=Check.failed("KEY_USAGE_DENIED"))
    assert shape(rule(case.run(), RuleName.CERTIFICATE_PROFILE)) == (FAILED, ev.POLICY_CERTIFICATE_PROFILE)


def _signer_with_eku(pki: LabPki, *purposes: x509.ObjectIdentifier, critical: bool = False) -> Issued:
    base = make_end_entity(pki.intermediate, "TITULAR SINTETICO EKU")
    builder = (
        x509.CertificateBuilder()
        .subject_name(base.cert.subject)
        .issuer_name(pki.intermediate.cert.subject)
        .public_key(base.key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=10))
        .not_valid_after(NOW + dt.timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage(list(purposes)), critical=critical)
    )
    return Issued(builder.sign(pki.intermediate.key, hashes.SHA256()), base.key)


OTHER_EKU = {
    "serverAuth": ExtendedKeyUsageOID.SERVER_AUTH,
    "codeSigning": ExtendedKeyUsageOID.CODE_SIGNING,
    "timeStamping": ExtendedKeyUsageOID.TIME_STAMPING,
    "OCSPSigning": ExtendedKeyUsageOID.OCSP_SIGNING,
}
COMPATIBLE_EKU = {
    "clientAuth": ExtendedKeyUsageOID.CLIENT_AUTH,
    "emailProtection": ExtendedKeyUsageOID.EMAIL_PROTECTION,
    "documentSigning": x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36"),
    "anyExtendedKeyUsage": ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,
}


def test_eku_absent_passes_with_a_diagnostic(good: Case) -> None:
    evidence = good.run()
    assert rule(evidence, RuleName.CERTIFICATE_PROFILE) == Check.passed()
    assert evidence.check == Check.passed()
    assert evidence.diagnostics == ("eku-absent",)


@pytest.mark.parametrize("purpose", sorted(OTHER_EKU))
def test_eku_without_a_signing_purpose_fails_the_certificate_profile(
    good: Case, pki: LabPki, purpose: str
) -> None:
    evidence = good.signer(_signer_with_eku(pki, OTHER_EKU[purpose])).run()
    assert_only(evidence, RuleName.CERTIFICATE_PROFILE, FAILED, ev.POLICY_CERTIFICATE_PROFILE)
    assert evidence.diagnostics == ()


def test_eku_with_several_incompatible_purposes_fails(good: Case, pki: LabPki) -> None:
    signer = _signer_with_eku(pki, *OTHER_EKU.values())
    evidence = good.signer(signer).run()
    assert_only(evidence, RuleName.CERTIFICATE_PROFILE, FAILED, ev.POLICY_CERTIFICATE_PROFILE)


@pytest.mark.parametrize("purpose", sorted(COMPATIBLE_EKU))
def test_eku_with_a_signing_compatible_purpose_passes_without_diagnostic(
    good: Case, pki: LabPki, purpose: str
) -> None:
    evidence = good.signer(_signer_with_eku(pki, COMPATIBLE_EKU[purpose])).run()
    assert evidence.check == Check.passed()
    assert evidence.diagnostics == ()


@pytest.mark.parametrize("purpose", sorted(COMPATIBLE_EKU))
def test_mixed_incompatible_and_compatible_eku_passes(good: Case, pki: LabPki, purpose: str) -> None:
    signer = _signer_with_eku(pki, ExtendedKeyUsageOID.SERVER_AUTH, COMPATIBLE_EKU[purpose])
    evidence = good.signer(signer).run()
    assert evidence.check == Check.passed()
    assert evidence.diagnostics == ()


def test_critical_compatible_eku_passes_with_a_diagnostic(good: Case, pki: LabPki) -> None:
    signer = _signer_with_eku(pki, ExtendedKeyUsageOID.CLIENT_AUTH, critical=True)
    evidence = good.signer(signer).run()
    assert evidence.check == Check.passed()
    assert evidence.diagnostics == ("eku-critical",)


def test_critical_incompatible_eku_still_fails(good: Case, pki: LabPki) -> None:
    signer = _signer_with_eku(pki, ExtendedKeyUsageOID.SERVER_AUTH, critical=True)
    assert_only(
        good.signer(signer).run(), RuleName.CERTIFICATE_PROFILE, FAILED, ev.POLICY_CERTIFICATE_PROFILE
    )


def test_ca_certificate_fails_first_even_with_a_compatible_eku(good: Case, pki: LabPki) -> None:
    ca = make_ca_with_eku(pki, ExtendedKeyUsageOID.CLIENT_AUTH)
    evidence = good.signer(ca).run()
    assert shape(rule(evidence, RuleName.CERTIFICATE_PROFILE)) == (FAILED, ev.POLICY_CERTIFICATE_PROFILE)
    assert evidence.diagnostics == ()  # the CA verdict is reached before the EKU is read


def make_ca_with_eku(pki: LabPki, purpose: x509.ObjectIdentifier) -> Issued:
    base = make_end_entity(pki.intermediate, "AC SINTETICA EKU")
    cert = (
        x509.CertificateBuilder()
        .subject_name(base.cert.subject)
        .issuer_name(pki.intermediate.cert.subject)
        .public_key(base.key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=10))
        .not_valid_after(NOW + dt.timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
        .sign(pki.intermediate.key, hashes.SHA256())
    )
    return Issued(cert, base.key)


def test_unreadable_extensions_make_the_profile_indeterminate(good: Case, pki: LabPki) -> None:
    def duplicate_key_usage(extensions: list[Any]) -> list[Any]:
        key_usage = [e for e in extensions if e["extn_id"].dotted == "2.5.29.15"]
        return [*extensions, key_usage[0]]

    forged = reissue_with_extensions(pki.signer, pki.intermediate, duplicate_key_usage)
    evidence = good.signer(forged).run()
    assert shape(rule(evidence, RuleName.CERTIFICATE_PROFILE)) == (INDET, ev.POLICY_CERTIFICATE_PROFILE)


# ------------------------------------------------------------------ trust anchor
def test_anchor_not_evaluated_is_indeterminate(good: Case) -> None:
    evidence = good.facts_with(anchor_sha256=None).run()
    assert_only(evidence, RuleName.TRUST_ANCHOR, INDET, ev.POLICY_TRUST_NOT_EVALUATED)


@pytest.mark.parametrize(
    "anchor",
    ["0" * 64, ROOT_V2, ROOT_V5.upper(), ROOT_V5[:-1], ROOT_V5 + "0", ""],
    ids=["unknown", "root-v2", "uppercase", "short", "long", "empty"],
)
def test_anchor_not_allowed_by_the_policy_fails(good: Case, anchor: str) -> None:
    evidence = good.facts_with(anchor_sha256=anchor).run()  # M-C07
    assert_only(evidence, RuleName.TRUST_ANCHOR, FAILED, ev.POLICY_TRUST_ANCHOR_NOT_ALLOWED)


# ------------------------------------------------------------------ policy list
@pytest.mark.parametrize("context", [None, "unavailable", "outdated", "not-accepted", "no-lpa"])
def test_unavailable_context_is_indeterminate(good: Case, context: str | None) -> None:
    contexts = {
        None: None,
        "unavailable": lpa_context(
            listed(P13), status=ContextStatus.UNAVAILABLE, reason="LPA_NOT_ACCEPTED", with_lpa=False
        ),
        "outdated": lpa_context(
            listed(P13), status=ContextStatus.OUTDATED, reason="LPA_PROVISIONING_OUTDATED", with_lpa=False
        ),
        "not-accepted": lpa_context(
            listed(P13), status=ContextStatus.NOT_ACCEPTED, reason="LPA_UPDATE_NOT_ACCEPTED", with_lpa=False
        ),
        "no-lpa": lpa_context(listed(P13), with_lpa=False),
    }
    evidence = good.with_(context=contexts[context]).run()
    assert_only(evidence, RuleName.POLICY_LIST, INDET, ev.POLICY_LIST_UNAVAILABLE)


def test_expired_lpa_is_stale(good: Case) -> None:
    context = lpa_context(
        listed(P13), status=ContextStatus.NOT_AUTHENTICATED, reason="LPA_EXPIRED", with_lpa=False
    )
    assert_only(good.with_(context=context).run(), RuleName.POLICY_LIST, INDET, ev.POLICY_LIST_STALE)  # M-C10


@pytest.mark.parametrize("reason", ["LPA_SIGNATURE_INVALID", "LPA_SIGNER_UNTRUSTED", "", "lpa_expired"])
def test_other_authentication_failures_are_not_authenticated(good: Case, reason: str) -> None:
    context = lpa_context(listed(P13), status=ContextStatus.NOT_AUTHENTICATED, reason=reason, with_lpa=False)
    assert_only(
        good.with_(context=context).run(), RuleName.POLICY_LIST, INDET, ev.POLICY_LIST_NOT_AUTHENTICATED
    )


def test_not_authenticated_context_with_an_lpa_is_never_used(good: Case) -> None:
    context = lpa_context(listed(P13), status=ContextStatus.NOT_AUTHENTICATED, reason="LPA_EXPIRED")
    assert_only(good.with_(context=context).run(), RuleName.POLICY_LIST, INDET, ev.POLICY_LIST_STALE)


def test_policy_not_listed_in_the_lpa_is_indeterminate(good: Case) -> None:
    context = lpa_context(listed(P12), LpaItem("2.999.1", P13.signing_period, "ab" * 32))
    assert_only(good.with_(context=context).run(), RuleName.POLICY_LIST, INDET, ev.POLICY_NOT_LISTED)


def test_policy_revoked_in_the_current_lpa_is_revoked(good: Case) -> None:
    context = lpa_context(listed(P13, revoked_at=NOW - dt.timedelta(days=1)))
    assert_only(good.with_(context=context).run(), RuleName.POLICY_LIST, INDET, ev.POLICY_REVOKED)


def test_policy_revoked_after_tref_is_still_active(good: Case) -> None:
    context = lpa_context(listed(P13, revoked_at=NOW + dt.timedelta(days=1)))
    assert good.with_(context=context).run().check == Check.passed()


def test_revocation_in_the_accepted_history_counts_when_the_current_lpa_omits_the_policy(good: Case) -> None:
    other = LpaItem("2.999.1", P13.signing_period, "ab" * 32)
    context = lpa_context(other, revocations=((P13.oid, NOW - dt.timedelta(days=2)),))
    assert_only(good.with_(context=context).run(), RuleName.POLICY_LIST, INDET, ev.POLICY_REVOKED)


def test_revocation_in_the_history_counts_even_if_the_current_lpa_lists_it_active(good: Case) -> None:
    context = lpa_context(listed(P13), revocations=((P13.oid, NOW - dt.timedelta(days=2)),))
    assert_only(good.with_(context=context).run(), RuleName.POLICY_LIST, INDET, ev.POLICY_REVOKED)


def test_history_revocation_of_another_policy_or_in_the_future_is_ignored(good: Case) -> None:
    context = lpa_context(
        listed(P13),
        revocations=((P12.oid, NOW - dt.timedelta(days=2)), (P13.oid, NOW + dt.timedelta(days=2))),
    )
    assert good.with_(context=context).run().check == Check.passed()


# ------------------------------------------------------------------ period
START, END = P13.signing_period


def test_tref_before_the_period_is_failed(good: Case) -> None:
    case = good.with_(tref=START - dt.timedelta(seconds=1)).dictionary_with(
        M=pdf_date(START - dt.timedelta(days=5))
    )
    evidence = case.run()
    assert shape(rule(evidence, RuleName.PERIOD)) == (FAILED, ev.POLICY_PERIOD)
    assert shape(rule(evidence, RuleName.POLICY_LIST)) == (FAILED, ev.POLICY_PERIOD)
    assert evidence.check.status is FAILED


def test_tref_after_the_period_is_indeterminate_never_passed(good: Case) -> None:
    later = END + dt.timedelta(seconds=1)
    case = good.with_(tref=later).dictionary_with(M=pdf_date(NOW))
    evidence = case.run()  # M-C17
    assert shape(rule(evidence, RuleName.PERIOD)) == (INDET, ev.POLICY_PERIOD)
    assert shape(rule(evidence, RuleName.POLICY_LIST)) == (INDET, ev.POLICY_PERIOD)
    assert shape(evidence.check) == (INDET, ev.POLICY_PERIOD)


@pytest.mark.parametrize("tref", [START, END], ids=["start", "end"])
def test_the_period_bounds_are_inclusive(good: Case, tref: dt.datetime) -> None:
    case = good.with_(tref=tref).dictionary_with(M=pdf_date(NOW))
    evidence = case.run()
    assert rule(evidence, RuleName.PERIOD) == Check.passed()
    assert rule(evidence, RuleName.POLICY_LIST) == Check.passed()


# ------------------------------------------------------------------ declared time (/M)
def test_declared_time_absent_is_indeterminate(good: Case) -> None:
    assert good.data.dictionary is not None
    entries = {k: v for k, v in good.data.dictionary.items() if k != "/M"}
    evidence = good.data_with(dictionary=entries).run()
    assert_only(evidence, RuleName.DECLARED_TIME, INDET, ev.POLICY_DECLARED_TIME_ABSENT)


@pytest.mark.parametrize(
    "value", ["garbage", "D:2026", "", "D:20261308120000Z", "D:20261208", "D:20261208120000"]
)
def test_declared_time_malformed_or_without_zone_is_invalid(good: Case, value: str) -> None:
    evidence = good.dictionary_with(M=value).run()
    assert_only(evidence, RuleName.DECLARED_TIME, INDET, ev.POLICY_DECLARED_TIME_INVALID)


def test_declared_time_after_tref_is_inconsistent(good: Case) -> None:
    evidence = good.dictionary_with(M=pdf_date(NOW + dt.timedelta(seconds=1))).run()
    assert_only(evidence, RuleName.DECLARED_TIME, FAILED, ev.POLICY_DECLARED_TIME_INCONSISTENT)


def test_declared_time_equal_to_tref_passes(good: Case) -> None:
    assert good.dictionary_with(M=pdf_date(NOW)).run().check == Check.passed()


def test_declared_time_before_the_certificate_validity_is_inconsistent(good: Case, pki: LabPki) -> None:
    before = pki.signer.cert.not_valid_before_utc - dt.timedelta(seconds=1)
    evidence = good.dictionary_with(M=pdf_date(before)).run()
    assert_only(evidence, RuleName.DECLARED_TIME, FAILED, ev.POLICY_DECLARED_TIME_INCONSISTENT)


def test_declared_time_after_the_certificate_validity_is_inconsistent(good: Case, pki: LabPki) -> None:
    after = pki.signer.cert.not_valid_after_utc + dt.timedelta(days=1)
    case = good.with_(tref=after + dt.timedelta(days=1)).dictionary_with(M=pdf_date(after))
    assert shape(rule(case.run(), RuleName.DECLARED_TIME)) == (FAILED, ev.POLICY_DECLARED_TIME_INCONSISTENT)


def test_declared_time_before_the_policy_period_fails_with_policy_period(good: Case, pki: LabPki) -> None:
    early = make_end_entity(
        pki.intermediate, "TITULAR SINTETICO ANTIGO", not_before=START - dt.timedelta(days=60)
    )
    case = good.signer(early).dictionary_with(M=pdf_date(START - dt.timedelta(days=1)))
    evidence = case.run()
    assert_only(evidence, RuleName.DECLARED_TIME, FAILED, ev.POLICY_PERIOD)


def test_declared_time_accepts_other_zones() -> None:
    instant = NOW - dt.timedelta(hours=1)
    local = instant.astimezone(dt.timezone(dt.timedelta(hours=-3)))
    text = local.strftime("D:%Y%m%d%H%M%S-03'00'")
    value = declared_time(_input(dictionary={"/M": text}))
    assert value == instant


def _input(**changes: Any) -> PolicyInput:
    base = PolicyInput(None, None, None, None, (), {})
    return dataclasses.replace(base, **changes)


def test_declared_time_helper_distinguishes_absent_invalid_and_valid() -> None:
    assert declared_time(_input(dictionary=None)) is None
    assert declared_time(_input(dictionary={})) is None
    assert declared_time(_input(dictionary={"/M": "garbage"})) == "invalid"
    assert declared_time(_input(dictionary={"/M": "D:20261208120000"})) == "invalid"
    assert declared_time(_input(dictionary={"/M": "D:20261208120000Z"})) == dt.datetime(
        2026, 12, 8, 12, tzinfo=dt.UTC
    )


@pytest.mark.parametrize("which", ["not_before", "not_after"])
def test_declared_time_equal_to_a_certificate_validity_bound_passes(
    good: Case, pki: LabPki, which: str
) -> None:
    bound = getattr(pki.signer.cert, f"not_valid_{which[4:]}_utc")
    case = good.with_(tref=max(NOW, bound)).dictionary_with(M=pdf_date(bound))
    assert rule(case.run(), RuleName.DECLARED_TIME) == Check.passed()


def test_declared_time_one_second_after_the_certificate_validity_is_inconsistent(
    good: Case, pki: LabPki
) -> None:
    after = pki.signer.cert.not_valid_after_utc + dt.timedelta(seconds=1)
    case = good.with_(tref=after + dt.timedelta(days=1)).dictionary_with(M=pdf_date(after))
    assert shape(rule(case.run(), RuleName.DECLARED_TIME)) == (FAILED, ev.POLICY_DECLARED_TIME_INCONSISTENT)


def test_declared_time_equal_to_the_policy_period_start_passes_and_one_second_before_fails(
    good: Case, pki: LabPki
) -> None:
    early = make_end_entity(
        pki.intermediate, "TITULAR SINTETICO ANTIGO", not_before=START - dt.timedelta(days=60)
    )
    case = good.signer(early)
    assert rule(case.dictionary_with(M=pdf_date(START)).run(), RuleName.DECLARED_TIME) == Check.passed()
    before = case.dictionary_with(M=pdf_date(START - dt.timedelta(seconds=1))).run()
    assert shape(rule(before, RuleName.DECLARED_TIME)) == (FAILED, ev.POLICY_PERIOD)


@pytest.mark.parametrize("value", ["D:20261208120000Z", "D:20261208120000+00'00'"])
def test_declared_time_utc_spellings_are_the_same_instant(value: str) -> None:
    expected = dt.datetime(2026, 12, 8, 12, tzinfo=dt.UTC)
    assert declared_time(_input(dictionary={"/M": value})) == expected


# ------------------------------------------------------------------ never passed on missing evidence (M-C11)
INDETERMINATE_CASES: dict[str, Callable[[Case], Case]] = {
    "attributes-unreadable": lambda c: c.data_with(attributes=None),
    "unknown-arc-oid": lambda c: c.policy(policy_value("2.16.76.1.7.9.9")),
    "not-implemented": lambda c: c.policy(policy_identifier(P11).dump()),
    "unexpected-attribute": lambda c: c.add(Attribute("1.2.3.4", (core.Null().dump(),))),
    "dictionary-missing": lambda c: c.data_with(dictionary=None),
    "key-usage": lambda c: c.facts_with(key_usage=Check.indeterminate("KEY_USAGE_UNKNOWN")),
    "anchor-unevaluated": lambda c: c.facts_with(anchor_sha256=None),
    "no-context": lambda c: c.with_(context=None),
    "after-period": lambda c: c.with_(tref=END + dt.timedelta(days=1)).dictionary_with(M=pdf_date(NOW)),
    "declared-time-invalid": lambda c: c.dictionary_with(M="garbage"),
}


@pytest.mark.parametrize("name", sorted(INDETERMINATE_CASES))
def test_any_indeterminate_rule_never_yields_passed(good: Case, name: str) -> None:
    evidence = INDETERMINATE_CASES[name](good).run()
    assert evidence.check.status is INDET
    assert evidence.check.code is not None
    assert any(r.check.status is INDET for r in evidence.rules)
    assert not any(r.check.status is FAILED for r in evidence.rules)


# ------------------------------------------------------------------ every code is emitted
def _scenario_codes() -> dict[str, Callable[[Case], Case]]:
    cades = dataclasses.replace(P13, format="CAdES")
    expect = Expectation("icpbr-pades-rb")

    def no_signer(c: Case) -> Case:
        return c.data_with(signer_certificate=None)

    def wrong_scv2_hash(c: Case) -> Case:
        value = signing_certificate_v2(c.data.signer_certificate or b"", cert_hash=bytes(32))
        return c.put(Attribute(SIGNING_CERTIFICATE_V2_OID, (value,)))

    def not_authenticated(reason: str) -> Callable[[Case], Case]:
        return lambda c: c.with_(
            context=lpa_context(
                listed(P13), status=ContextStatus.NOT_AUTHENTICATED, reason=reason, with_lpa=False
            )
        )

    def after(c: Case) -> Case:
        return c.with_(tref=END + dt.timedelta(days=1)).dictionary_with(M=pdf_date(NOW))

    def declared_absent(c: Case) -> Case:
        entries = {k: v for k, v in (c.data.dictionary or {}).items() if k != "/M"}
        return c.data_with(dictionary=entries)

    return {
        ev.POLICY_ABSENT: lambda c: c.drop(SIG_POLICY_ID_OID),
        ev.POLICY_EXPECTED_ABSENT: lambda c: c.drop(SIG_POLICY_ID_OID).with_(expectation=expect),
        ev.POLICY_UNKNOWN: lambda c: c.policy(policy_value("2.16.76.1.7.1.11.1.3.1")),
        ev.POLICY_NOT_IMPLEMENTED: lambda c: c.policy(policy_identifier(P10).dump()),
        ev.POLICY_REVOKED: lambda c: c.with_(
            context=lpa_context(listed(P13), revocations=((P13.oid, NOW - dt.timedelta(days=1)),))
        ),
        ev.POLICY_UNEXPECTED: lambda c: c.with_(expectation=Expectation("other")),
        ev.POLICY_FORMAT_MISMATCH: lambda c: c.with_(registry=(cades,)),
        ev.POLICY_HASH_MISMATCH: lambda c: c.policy(policy_value(hash_value=bytes(32))),
        ev.POLICY_HASH_ALGORITHM_INVALID: lambda c: c.policy(policy_value(hash_alg=alg(SHA512_OID))),
        ev.POLICY_ATTRIBUTE_INVALID: lambda c: c.policy(b"\x05\x00"),
        ev.POLICY_ATTRIBUTE_MISSING: lambda c: c.drop(MESSAGE_DIGEST_OID),
        ev.POLICY_ATTRIBUTE_FORBIDDEN: lambda c: c.add(Attribute(SIGNING_TIME_OID, (core.Null().dump(),))),
        ev.POLICY_ATTRIBUTE_UNEXPECTED: lambda c: c.add(Attribute("1.2.3.4", (core.Null().dump(),))),
        ev.POLICY_SIGNING_CERTIFICATE_INVALID: wrong_scv2_hash,
        ev.POLICY_SIGNER_CERTIFICATE_ABSENT: no_signer,
        ev.POLICY_DICTIONARY_MISMATCH: lambda c: c.dictionary_with(Filter="/Adobe.PPKLite"),
        ev.POLICY_DICTIONARY_FORBIDDEN: lambda c: c.data_with(forbidden_entries=("/Cert",)),
        ev.POLICY_ALGORITHM_UNSUPPORTED: lambda c: c.data_with(
            signature_algorithm=ED25519_PH, digest_algorithm=SHA512_OID
        ),
        ev.POLICY_ALGORITHM_NOT_ALLOWED: lambda c: c.data_with(
            signature_algorithm=SHA1_RSA, digest_algorithm=SHA1_OID
        ),
        ev.POLICY_CERTIFICATE_PROFILE: lambda c: c.facts_with(key_usage=Check.failed("KEY_USAGE_DENIED")),
        ev.POLICY_TRUST_ANCHOR_NOT_ALLOWED: lambda c: c.facts_with(anchor_sha256="0" * 64),
        ev.POLICY_TRUST_NOT_EVALUATED: lambda c: c.facts_with(anchor_sha256=None),
        ev.POLICY_LIST_UNAVAILABLE: lambda c: c.with_(context=None),
        ev.POLICY_LIST_STALE: not_authenticated("LPA_EXPIRED"),
        ev.POLICY_LIST_NOT_AUTHENTICATED: not_authenticated("LPA_SIGNATURE_INVALID"),
        ev.POLICY_NOT_LISTED: lambda c: c.with_(context=lpa_context(listed(P12))),
        ev.POLICY_PERIOD: after,
        ev.POLICY_DECLARED_TIME_ABSENT: declared_absent,
        ev.POLICY_DECLARED_TIME_INVALID: lambda c: c.dictionary_with(M="garbage"),
        ev.POLICY_DECLARED_TIME_INCONSISTENT: lambda c: c.dictionary_with(
            M=pdf_date(NOW + dt.timedelta(hours=1))
        ),
        ev.POLICY_STRUCTURE_NOT_EVALUATED: lambda c: c.data_with(dictionary=None),
    }


SCENARIOS = _scenario_codes()


def test_every_evaluator_code_has_a_scenario() -> None:
    assert set(SCENARIOS) == set(CODES)
    assert len(CODES) == len(set(CODES))


@pytest.mark.parametrize("code", CODES)
def test_scenario_emits_its_code_and_a_valid_p0_check(good: Case, code: str) -> None:
    evidence = SCENARIOS[code](good).run()
    assert code in emitted_codes(evidence)
    assert evidence.check.status is not PASSED
    assert evidence.check.code is not None  # Check validates the P0 pattern on construction


# ------------------------------------------------------------------ capture
def _signer_info(attributes: tuple[Attribute, ...]) -> cms.SignerInfo:
    members = b"".join(seq(oid(a.oid), tlv(0x31, b"".join(a.values))) for a in attributes)
    der = seq(
        core.Integer(1).dump(),
        tlv(0x80, b"\x01" * 20),  # sid: subjectKeyIdentifier [0]
        alg(SHA256_OID),
        tlv(0xA0, members),  # signedAttrs [0] IMPLICIT
        alg(SHA256_RSA),
        octet(b"\x00"),
    )
    return cms.SignerInfo.load(der)


class _Embedded:
    def __init__(
        self, signer_der: bytes, certificates: tuple[bytes, ...], sig_object: Mapping[str, object]
    ) -> None:
        self.signer_info = _signer_info(signed_attributes(signer_der))
        self.signed_data = {
            "certificates": [cms.CertificateChoices({"certificate": _asn1_cert(c)}) for c in certificates]
        }
        self.signer_cert = _asn1_cert(signer_der)
        self.sig_object = sig_object


def _asn1_cert(der: bytes) -> Any:
    from asn1crypto import x509 as asn1_x509

    return asn1_x509.Certificate.load(der)


def _dictionary(**extra: Any) -> DictionaryObject:
    entries: dict[Any, Any] = {
        NameObject("/Filter"): NameObject("/" + P13.pdf_filter),
        NameObject("/SubFilter"): NameObject("/" + P13.pdf_subfilter),
        NameObject("/M"): TextStringObject(pdf_date(NOW - dt.timedelta(hours=1))),
    }
    entries.update({NameObject(k): v for k, v in extra.items()})
    return DictionaryObject(entries)


def test_capture_reads_attributes_algorithms_certificates_and_dictionary(pki: LabPki) -> None:
    embedded = _Embedded(pki.signer.der, (pki.signer.der, pki.intermediate.der), _dictionary())
    data = capture(embedded, dictionary_trusted=True)
    assert data.attributes is not None
    assert {a.oid for a in data.attributes} == {
        CONTENT_TYPE_OID,
        MESSAGE_DIGEST_OID,
        SIGNING_CERTIFICATE_V2_OID,
        SIG_POLICY_ID_OID,
    }
    assert (data.signature_algorithm, data.digest_algorithm) == (SHA256_RSA, SHA256_OID)
    assert data.signer_certificate == pki.signer.der
    assert data.certificates == (pki.signer.der, pki.intermediate.der)
    assert data.dictionary is not None
    assert data.dictionary["/Filter"] == "/" + P13.pdf_filter
    assert data.dictionary["/SubFilter"] == "/" + P13.pdf_subfilter
    assert data.forbidden_entries == ()
    assert data.policy_oid() == P13.oid


def test_capture_fills_the_algorithm_parameters_as_der_bytes(pki: LabPki) -> None:
    embedded = _Embedded(pki.signer.der, (pki.signer.der,), _dictionary())
    data = capture(embedded, dictionary_trusted=True)
    assert isinstance(data.digest_parameters, bytes)
    assert isinstance(data.signature_parameters, bytes)
    assert data.digest_parameters == b""  # written without NULL
    assert data.signature_parameters == b""


def test_capture_reads_explicit_null_parameters_and_eddsa_length(pki: LabPki) -> None:
    embedded = _Embedded(pki.signer.der, (pki.signer.der,), _dictionary())
    members = b"".join(
        seq(oid(a.oid), tlv(0x31, b"".join(a.values))) for a in signed_attributes(pki.signer.der)
    )
    embedded.signer_info = cms.SignerInfo.load(
        seq(
            core.Integer(1).dump(),
            tlv(0x80, b"\x01" * 20),
            alg(SHA256_OID, null=True),
            tlv(0xA0, members),
            seq(oid(ED448), tlv(0x30, b"")),
            octet(b"\x00"),
        )
    )
    data = capture(embedded, dictionary_trusted=False)
    assert data.digest_parameters == b"\x05\x00"
    assert data.signature_parameters == b"\x30\x00"


def test_capture_lists_forbidden_entries_but_not_reference(pki: LabPki) -> None:
    sig = _dictionary(
        **{"/Cert": TextStringObject("x"), "/R": NameObject("/R"), "/Reference": TextStringObject("y")}
    )
    sig[NameObject("/Prop_AuthType")] = NameObject("/PKCS7")
    data = capture(_Embedded(pki.signer.der, (pki.signer.der,), sig), dictionary_trusted=True)
    assert data.forbidden_entries == ("/Cert", "/R", "/Prop_AuthType")


def test_capture_without_a_trusted_dictionary_reads_none(pki: LabPki) -> None:
    embedded = _Embedded(pki.signer.der, (pki.signer.der,), _dictionary(**{"/Cert": TextStringObject("x")}))
    data = capture(embedded, dictionary_trusted=False)
    assert data.dictionary is None
    assert data.forbidden_entries == ()
    assert data.attributes is not None  # the CMS facts do not depend on the dictionary


def test_capture_never_raises_on_an_unreadable_signature() -> None:
    data = capture(SimpleNamespace(), dictionary_trusted=False)
    assert data == PolicyInput(None, None, None, None, (), None, ())


def test_capture_isolates_each_failure(pki: LabPki) -> None:
    class NoCertificates(_Embedded):
        @property
        def signed_data(self) -> object:  # type: ignore[override]
            raise ValueError("unreadable")

        @signed_data.setter
        def signed_data(self, value: object) -> None:
            return None

    embedded = NoCertificates(pki.signer.der, (pki.signer.der,), _dictionary())
    data = capture(embedded, dictionary_trusted=True)
    assert data.attributes is not None
    assert data.certificates == ()
    assert data.signer_certificate == pki.signer.der


def test_policy_oid_helper_reads_only_a_single_well_formed_value(good: Case) -> None:
    assert good.data.policy_oid() == P13.oid
    value = policy_identifier(P13).dump()
    assert good.add(Attribute(SIG_POLICY_ID_OID, (value,))).data.policy_oid() is None
    assert good.put(Attribute(SIG_POLICY_ID_OID, (value, value))).data.policy_oid() is None
    assert good.policy(b"\x05\x00").data.policy_oid() is None
    assert good.drop(SIG_POLICY_ID_OID).data.policy_oid() is None
    assert good.data_with(attributes=None).data.policy_oid() is None


@pytest.mark.parametrize("entry", ["/Filter", "/SubFilter"])
def test_capture_a_text_string_filter_is_never_a_name(pki: LabPki, entry: str, good: Case) -> None:
    right = "/" + (P13.pdf_filter if entry == "/Filter" else P13.pdf_subfilter)
    sig = _dictionary(**{entry: TextStringObject(right)})  # right text, wrong PDF type
    data = capture(_Embedded(pki.signer.der, (pki.signer.der,), sig), dictionary_trusted=True)
    assert data.dictionary is not None
    assert data.dictionary[entry] == ""
    evidence = good.data_with(
        dictionary={**data.dictionary, "/M": pdf_date(NOW - dt.timedelta(hours=1))}
    ).run()
    assert shape(rule(evidence, RuleName.DICTIONARY)) == (FAILED, ev.POLICY_DICTIONARY_MISMATCH)  # M-N15
