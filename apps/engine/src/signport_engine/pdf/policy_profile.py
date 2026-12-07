# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a policy-bound signature must look like (E7b.2), derived from the registry entry and never
from the PDF or CMS under check (no circular validation). Shared by preparation, completion,
recovery and the independent re-checks of the bindings. Every check raises ``ValueError``.

Encodings (plan §21.2, errata E-8): SHA-2 ``AlgorithmIdentifier`` without parameters in
``SignedData.digestAlgorithms`` and ``SignerInfo.digestAlgorithm`` (RFC 5754 §2);
``sha256WithRSAEncryption`` with NULL (RFC 4055 §5). Compared on the raw DER, because asn1crypto
reads an encoded NULL and an absent parameter alike (spike S4).
"""

from dataclasses import dataclass
from typing import cast

from asn1crypto import cms
from pyhanko.pdf_utils import generic

from signport_engine.policies.icp_brasil.registry import (
    CONTENT_TYPE_OID,
    MESSAGE_DIGEST_OID,
    SIG_POLICY_ID_OID,
    SIGNING_CERTIFICATE_V2_OID,
    SignaturePolicy,
    expected_policy_attribute,
)

SHA256_NO_PARAMETERS_DER = bytes.fromhex("300b0609608648016503040201")  # RFC 5754 §2
SHA256_WITH_RSA_NULL_DER = bytes.fromhex("300d06092a864886f70d01010b0500")  # RFC 4055 §5
FORBIDDEN_DICTIONARY_ENTRIES = ("/Cert", "/R", "/Prop_AuthType", "/Reference")
ADRB_ATTRIBUTES = frozenset(
    {CONTENT_TYPE_OID, MESSAGE_DIGEST_OID, SIGNING_CERTIFICATE_V2_OID, SIG_POLICY_ID_OID}
)


@dataclass(frozen=True, slots=True)
class SignatureExpectation:
    """What a prepared or finalized signature must look like, derived from the registry entry
    (never from the PDF or the CMS being checked: no circular validation)."""

    filter: str  # e.g. "/PBAD_PAdES"
    subfilter: str  # e.g. "/PBAD.PAdES"
    attribute_oids: frozenset[str]
    policy_attribute: bytes  # DER of the sigPolicyId attribute (registry)
    require_m: bool = True


def expectation_for(policy: SignaturePolicy) -> SignatureExpectation:
    return SignatureExpectation(
        filter="/" + policy.pdf_filter,
        subfilter="/" + policy.pdf_subfilter,
        attribute_oids=ADRB_ATTRIBUTES,
        policy_attribute=expected_policy_attribute(policy),
    )


def check_signature_dictionary(sig: generic.DictionaryObject, expectation: SignatureExpectation) -> None:
    """The mandated entries, exactly. Raises ``ValueError`` with a short reason."""
    if sig.get("/Type") != "/Sig":
        raise ValueError("signature dictionary /Type must be /Sig")
    if sig.get("/Filter") != expectation.filter or sig.get("/SubFilter") != expectation.subfilter:
        raise ValueError("signature dictionary /Filter or /SubFilter differs from the policy")
    if expectation.require_m and "/M" not in sig:
        raise ValueError("signature dictionary lacks /M")
    if any(name in sig for name in FORBIDDEN_DICTIONARY_ENTRIES):
        raise ValueError("signature dictionary has an entry the policy forbids")


def check_cms_encoding(cms_der: bytes, signed_attrs_der: bytes, signature: bytes | None) -> None:
    """Independent re-read of the encodings D-08 mandates (raw DER, since asn1crypto reads an
    encoded NULL and an absent parameter alike). Raises ``ValueError``."""
    content_info = cms.ContentInfo.load(cms_der, strict=True)
    if content_info["content_type"].native != "signed_data":
        raise ValueError("CMS is not SignedData")
    signed_data = cast(cms.SignedData, content_info["content"])
    digest_algorithms = list(signed_data["digest_algorithms"])
    if [a.dump() for a in digest_algorithms] != [SHA256_NO_PARAMETERS_DER]:
        raise ValueError("SignedData.digestAlgorithms must be SHA-256 without parameters")
    infos = cast(cms.SignerInfos, signed_data["signer_infos"])
    if len(infos) != 1:
        raise ValueError("CMS must have exactly one SignerInfo")
    info = cast(cms.SignerInfo, infos[0])
    if info["digest_algorithm"].dump() != SHA256_NO_PARAMETERS_DER:
        raise ValueError("SignerInfo.digestAlgorithm must be SHA-256 without parameters")
    if info["signature_algorithm"].dump() != SHA256_WITH_RSA_NULL_DER:
        raise ValueError("SignerInfo.signatureAlgorithm must be sha256WithRSAEncryption with NULL")
    if info["signed_attrs"].untag().dump() != signed_attrs_der:
        raise ValueError("CMS signed attributes differ from the frozen ones")
    if signature is not None and info["signature"].native != signature:
        raise ValueError("CMS signature differs from the verified one")


def check_signed_attributes(signed_attrs_der: bytes, expectation: SignatureExpectation) -> None:
    """Exactly the mandated attributes, one value each, the registry's sigPolicyId byte for byte,
    and canonical DER (re-encoding is byte-identical). Raises ``ValueError``."""
    attrs = cms.CMSAttributes.load(signed_attrs_der, strict=True)
    oids = [a["type"].dotted for a in attrs]
    if len(oids) != len(set(oids)) or frozenset(oids) != expectation.attribute_oids:
        raise ValueError("unexpected signed attribute set")
    if any(len(a["values"]) != 1 for a in attrs):
        raise ValueError("signed attribute must have exactly one value")
    found = [a.dump() for a in attrs if a["type"].dotted == SIG_POLICY_ID_OID]
    if found != [expectation.policy_attribute]:
        raise ValueError("sigPolicyId differs from the registry")
    if cms.CMSAttributes.load(signed_attrs_der).dump(force=True) != signed_attrs_der:
        raise ValueError("signed attributes are not canonical DER")
