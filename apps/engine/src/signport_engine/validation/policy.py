# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validation profiles, the strict revocation policy and evidence limits (E5a)."""

from dataclasses import dataclass

from asn1crypto import crl as asn1_crl
from asn1crypto import ocsp as asn1_ocsp
from cryptography import x509
from cryptography.x509 import ocsp
from pyhanko.sign.validation.settings import KeyUsageConstraints
from pyhanko_certvalidator.policy_decl import (
    CertRevTrustPolicy,
    RevocationCheckingPolicy,
    RevocationCheckingRule,
)

from signport_engine.eku import DOCUMENT_SIGNER_PURPOSES
from signport_engine.errors import EngineError, ErrorCode

# The ONLY revocation policy the Engine uses. Revocation information (CRL or OCSP) is required
# for the end entity AND every intermediate, whether or not the certificate declares where to
# find it. Never CHECK_IF_DECLARED (the legacy "hard-fail" mode, E2 critical finding) and
# never a soft-fail rule.
REVOCATION_RULE = RevocationCheckingRule.CRL_OR_OCSP_REQUIRED
STRICT_REVOCATION = CertRevTrustPolicy(
    RevocationCheckingPolicy(
        ee_certificate_rule=REVOCATION_RULE,
        intermediate_ca_cert_rule=REVOCATION_RULE,
    )
)


@dataclass(frozen=True, slots=True)
class ValidationProfile:
    """Certificate requirements for signing certificates.

    Two profiles exist: the SYNTHETIC E5a profile, whose key-usage rules (digitalSignature AND
    nonRepudiation; keyCertSign/cRLSign forbidden) are test-profile choices, and the normative
    ``icp-brasil`` profile (E7c.1, D-11), used for signatures that declare an ICP-Brasil policy."""

    name: str
    key_usage: frozenset[str]  # asn1crypto names; ALL are required
    forbidden_key_usage: frozenset[str]
    extended_key_usage: frozenset[str]  # empty: no EKU required
    min_rsa_bits: int
    max_chain_length: int  # certificates from the end entity to the anchor, inclusive
    # E10.1 (#32): role of a DOCUMENT SIGNER. Non-empty: a PRESENT Extended Key Usage must list
    # at least one of these purposes (RFC 5280 §4.2.1.12: a present EKU limits the certificate
    # to the purposes it lists); an ABSENT EKU is no restriction. Empty: this check does not
    # apply (other roles, e.g. the LPA signer, whose stricter rule is checked explicitly).
    document_signer_purposes: frozenset[str] = frozenset()

    def key_usage_constraints(self) -> KeyUsageConstraints:
        return KeyUsageConstraints(
            key_usage=set(self.key_usage),
            key_usage_forbidden=set(self.forbidden_key_usage),
            extd_key_usage=set(self.extended_key_usage) or None,
            explicit_extd_key_usage_required=bool(self.extended_key_usage),
            match_all_key_usages=True,
        )


# Synthetic E5a profile (see the class docstring): not an ICP-Brasil requirement.
SYNTHETIC_PROFILE = ValidationProfile(
    name="synthetic",
    key_usage=frozenset({"digital_signature", "non_repudiation"}),
    forbidden_key_usage=frozenset({"key_cert_sign", "crl_sign"}),
    extended_key_usage=frozenset(),
    min_rsa_bits=2048,
    max_chain_length=6,
    document_signer_purposes=DOCUMENT_SIGNER_PURPOSES,
)


# ICP-Brasil end-entity signature profile (E7c.1, D-11; DOC-ICP-04 v8.3 Annex I §1):
# digitalSignature required [N]; nonRepudiation and keyEncipherment optional [N]; keyCertSign and
# cRLSign forbidden on a signer certificate [D]; a present EKU must list a document-signing
# purpose (E10.1, the document-signer role; the policy evaluator keeps its own E7C-REV-01 rule),
# an absent one is no restriction; RSA at least 2048 bits (DOC-ICP-01.01 v6.0 item 2).
ICP_BRASIL_PROFILE = ValidationProfile(
    name="icp-brasil",
    key_usage=frozenset({"digital_signature"}),
    forbidden_key_usage=frozenset({"key_cert_sign", "crl_sign"}),
    extended_key_usage=frozenset(),
    min_rsa_bits=2048,
    max_chain_length=6,
    document_signer_purposes=DOCUMENT_SIGNER_PURPOSES,
)


@dataclass(frozen=True, slots=True)
class EvidenceLimits:
    max_items: int = 20
    max_crl_bytes: int = 16 * 1024 * 1024
    max_ocsp_bytes: int = 256 * 1024
    max_certificates: int = 50
    max_certificate_bytes: int = 64 * 1024


@dataclass(frozen=True, slots=True)
class RevocationEvidence:
    """Revocation evidence explicitly supplied for an offline validation (DER bytes)."""

    crls: tuple[bytes, ...] = ()
    ocsps: tuple[bytes, ...] = ()

    def merged(self, other: "RevocationEvidence") -> "RevocationEvidence":
        """Supplied plus collected (online) evidence, for the definitive offline evaluation."""
        return RevocationEvidence(self.crls + other.crls, self.ocsps + other.ocsps)

    def check(self, limits: EvidenceLimits) -> None:
        """Bounds and well-formedness. Supplied evidence that is not valid DER is a bad request;
        it never reaches certvalidator (whose constructor would raise on it)."""
        if len(self.crls) + len(self.ocsps) > limits.max_items:
            raise EngineError(ErrorCode.PAYLOAD_TOO_LARGE, "Too many revocation evidence items.")
        if any(len(c) > limits.max_crl_bytes for c in self.crls) or any(
            len(o) > limits.max_ocsp_bytes for o in self.ocsps
        ):
            raise EngineError(ErrorCode.PAYLOAD_TOO_LARGE, "Revocation evidence item too large.")
        try:
            for der in self.crls:
                x509.load_der_x509_crl(der)
                asn1_crl.CertificateList.load(der, strict=True).native  # noqa: B018 - full parse
            for der in self.ocsps:
                ocsp.load_der_ocsp_response(der)
                asn1_ocsp.OCSPResponse.load(der, strict=True).native  # noqa: B018 - full parse
        except ValueError:
            raise EngineError(ErrorCode.VALIDATION_FAILED, "Revocation evidence is not valid DER.") from None
