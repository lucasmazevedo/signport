# SPDX-License-Identifier: AGPL-3.0-or-later
"""Normative evaluation of a received PAdES signature against the ICP-Brasil registry (E7c.2).

Independent of the AD-RB generator: nothing here reuses the generation checks of
``pdf/policy_profile.py`` (which are stricter on purpose, e.g. byte-identical sigPolicyId, no
``/Reference``). Validation applies the rules of the policy (DOC-ICP-15.03 v9.1, Table A.14/A.15
/A.18, Annex 2 Title 11; plan §10.2) to what a signer may legitimately send.

The result is the P0 ``policy`` dimension plus per-rule evidence for the sealed report. The policy
dimension never promotes another one: the document decision is still the worst dimension, and
the trust-anchor rule needs a path the library validated (no path, no ``passed``).

Classification legend used in the comments: [N] normative, [I] interpretation, [D] decision.
"""

import datetime as dt
import enum
import hashlib
import hmac
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from asn1crypto import algos, cms, tsp
from asn1crypto import core as asn1_core
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import parse_pdf_date
from pyhanko.sign.ades.cades_asn1 import SignaturePolicyIdentifier

from signport_engine.policies.icp_brasil.basis import current_basis
from signport_engine.policies.icp_brasil.registry import (
    CONTENT_TYPE_OID,
    SHA256_OID,
    SIG_POLICY_ID_OID,
    SIGNING_CERTIFICATE_V2_OID,
    SignaturePolicy,
    Support,
    by_oid,
    registry_sha256,
)
from signport_engine.policies.icp_brasil.state import (
    ContextStatus,
    PolicyContext,
    PolicyStatus,
    policy_status,
)
from signport_engine.validation.checks import Check, CheckStatus

# ------------------------------------------------------------------ codes (P0 Check.code values)
POLICY_ABSENT = "POLICY_ABSENT"
POLICY_EXPECTED_ABSENT = "POLICY_EXPECTED_ABSENT"
POLICY_UNKNOWN = "POLICY_UNKNOWN"
POLICY_NOT_IMPLEMENTED = "POLICY_NOT_IMPLEMENTED"
POLICY_REVOKED = "POLICY_REVOKED"
POLICY_UNEXPECTED = "POLICY_UNEXPECTED"
POLICY_FORMAT_MISMATCH = "POLICY_FORMAT_MISMATCH"
POLICY_HASH_MISMATCH = "POLICY_HASH_MISMATCH"
POLICY_HASH_ALGORITHM_INVALID = "POLICY_HASH_ALGORITHM_INVALID"
POLICY_ATTRIBUTE_INVALID = "POLICY_ATTRIBUTE_INVALID"
POLICY_ATTRIBUTE_MISSING = "POLICY_ATTRIBUTE_MISSING"
POLICY_ATTRIBUTE_FORBIDDEN = "POLICY_ATTRIBUTE_FORBIDDEN"
POLICY_ATTRIBUTE_UNEXPECTED = "POLICY_ATTRIBUTE_UNEXPECTED"
POLICY_SIGNING_CERTIFICATE_INVALID = "POLICY_SIGNING_CERTIFICATE_INVALID"
POLICY_SIGNER_CERTIFICATE_ABSENT = "POLICY_SIGNER_CERTIFICATE_ABSENT"
POLICY_DICTIONARY_MISMATCH = "POLICY_DICTIONARY_MISMATCH"
POLICY_DICTIONARY_FORBIDDEN = "POLICY_DICTIONARY_FORBIDDEN"
POLICY_ALGORITHM_NOT_ALLOWED = "POLICY_ALGORITHM_NOT_ALLOWED"
POLICY_CERTIFICATE_PROFILE = "POLICY_CERTIFICATE_PROFILE"
POLICY_TRUST_ANCHOR_NOT_ALLOWED = "POLICY_TRUST_ANCHOR_NOT_ALLOWED"
POLICY_TRUST_NOT_EVALUATED = "POLICY_TRUST_NOT_EVALUATED"
POLICY_LIST_UNAVAILABLE = "POLICY_LIST_UNAVAILABLE"
POLICY_LIST_STALE = "POLICY_LIST_STALE"
POLICY_LIST_NOT_AUTHENTICATED = "POLICY_LIST_NOT_AUTHENTICATED"
POLICY_NOT_LISTED = "POLICY_NOT_LISTED"
POLICY_PERIOD = "POLICY_PERIOD"
POLICY_DECLARED_TIME_ABSENT = "POLICY_DECLARED_TIME_ABSENT"
POLICY_DECLARED_TIME_INVALID = "POLICY_DECLARED_TIME_INVALID"
POLICY_DECLARED_TIME_INCONSISTENT = "POLICY_DECLARED_TIME_INCONSISTENT"
POLICY_STRUCTURE_NOT_EVALUATED = "POLICY_STRUCTURE_NOT_EVALUATED"
POLICY_ALGORITHM_UNSUPPORTED = "POLICY_ALGORITHM_UNSUPPORTED"

CODES: tuple[str, ...] = (
    POLICY_ALGORITHM_UNSUPPORTED,
    POLICY_ABSENT,
    POLICY_EXPECTED_ABSENT,
    POLICY_UNKNOWN,
    POLICY_NOT_IMPLEMENTED,
    POLICY_REVOKED,
    POLICY_UNEXPECTED,
    POLICY_FORMAT_MISMATCH,
    POLICY_HASH_MISMATCH,
    POLICY_HASH_ALGORITHM_INVALID,
    POLICY_ATTRIBUTE_INVALID,
    POLICY_ATTRIBUTE_MISSING,
    POLICY_ATTRIBUTE_FORBIDDEN,
    POLICY_ATTRIBUTE_UNEXPECTED,
    POLICY_SIGNING_CERTIFICATE_INVALID,
    POLICY_SIGNER_CERTIFICATE_ABSENT,
    POLICY_DICTIONARY_MISMATCH,
    POLICY_DICTIONARY_FORBIDDEN,
    POLICY_ALGORITHM_NOT_ALLOWED,
    POLICY_CERTIFICATE_PROFILE,
    POLICY_TRUST_ANCHOR_NOT_ALLOWED,
    POLICY_TRUST_NOT_EVALUATED,
    POLICY_LIST_UNAVAILABLE,
    POLICY_LIST_STALE,
    POLICY_LIST_NOT_AUTHENTICATED,
    POLICY_NOT_LISTED,
    POLICY_PERIOD,
    POLICY_DECLARED_TIME_ABSENT,
    POLICY_DECLARED_TIME_INVALID,
    POLICY_DECLARED_TIME_INCONSISTENT,
    POLICY_STRUCTURE_NOT_EVALUATED,
)

# [N] A.18: entries the signature dictionary must not carry (validation list; the generator is
# stricter and also omits /Reference, which A.18 does not forbid).
FORBIDDEN_DICTIONARY_ENTRIES = ("/Cert", "/R", "/Prop_AuthType")
_SPURI_OID = "1.2.840.113549.1.9.16.5.1"
_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
_RSA_BY_DIGEST = {
    "2.16.840.1.101.3.4.2.1": "1.2.840.113549.1.1.11",
    "2.16.840.1.101.3.4.2.3": "1.2.840.113549.1.1.13",
}
_SHA256, _SHA512 = "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.3"
_SHAKE256_LEN = "2.16.840.1.101.3.4.2.18"  # id-shake256-len (RFC 8702)
_SHAKE256_512 = b"\x02\x02\x02\x00"  # its parameters: INTEGER 512 (DER)
# E7C-REV-05. Every algorithm the registry may list: (key family, CMS digestAlgorithm values allowed
# with it). An algorithm missing here is refused (fail closed).
# - [N] RFC 5754 §3: RSA and ECDSA with the digest of the algorithm.
# - [N] RFC 8419 §2.3/§3.1 (signed attributes present, always in PAdES): Ed25519 with id-sha512,
#   parameters absent; Ed448 with id-shake256-len, parameters INTEGER 512; the signature algorithm
#   parameters absent. SHA-512 with Ed448 and id-shake256 (no length) are NOT allowed.
_ALGORITHMS: dict[str, tuple[str, frozenset[str]]] = {
    "1.2.840.113549.1.1.11": ("rsa", frozenset({_SHA256})),
    "1.2.840.113549.1.1.13": ("rsa", frozenset({_SHA512})),
    "1.2.840.10045.4.3.2": ("ec", frozenset({_SHA256})),
    "1.2.840.10045.4.3.4": ("ec", frozenset({_SHA512})),
    "1.3.101.112": ("ed25519", frozenset({_SHA512})),
    "1.3.101.113": ("ed448", frozenset({_SHAKE256_LEN})),
}
_EDDSA_DIGEST_PARAMETERS = {_SHA512: b"", _SHAKE256_LEN: _SHAKE256_512}
# [N] DOC-ICP-01.01 v6.0 item 2 lists the "ph" variants; [I] RFC 8419 uses PureEdDSA only and no
# CMS definition exists for them: allowed by the policy but not evaluable (indeterminate, never
# "not allowed" for lack of support).
_EDDSA_PREHASH = frozenset({"1.3.101.114", "1.3.101.115"})
_HASH_BY_OID = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
# E7C-REV-01: [N] DOC-ICP-04 v8.3 Annex I §1 item 8.7 (clientAuth mandatory, emailProtection
# optional, non-critical); [I] RFC 9336 documentSigning and anyExtendedKeyUsage are compatible.
_SIGNATURE_PURPOSES = frozenset(
    {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.36", "2.5.29.37.0"}
)


# ------------------------------------------------------------------ input captured from the PDF
@dataclass(frozen=True, slots=True)
class Attribute:
    oid: str
    values: tuple[bytes, ...]  # DER of each value


@dataclass(frozen=True, slots=True)
class PolicyInput:
    """What the evaluator reads from ONE signature, captured once from the shared E6 analysis.

    ``dictionary`` is the signature dictionary as signed: set only when the E6 structure check
    passed (which refuses a signature object redefined after signing), never from a later
    revision. ``attributes`` is None when the signed attributes cannot be read."""

    attributes: tuple[Attribute, ...] | None
    signature_algorithm: str | None
    digest_algorithm: str | None
    signer_certificate: bytes | None
    certificates: tuple[bytes, ...]
    dictionary: Mapping[str, str] | None
    forbidden_entries: tuple[str, ...] = ()
    digest_parameters: bytes | None = None  # DER of the digestAlgorithm parameters; b"" absent
    signature_parameters: bytes | None = None  # same for the signatureAlgorithm

    def policy_oid(self) -> str | None:
        """OID of the single sigPolicyId value, when it is readable (for profile selection)."""
        if self.attributes is None:
            return None
        found = [a for a in self.attributes if a.oid == SIG_POLICY_ID_OID]
        if len(found) != 1 or len(found[0].values) != 1:
            return None
        try:
            parsed = SignaturePolicyIdentifier.load(found[0].values[0], strict=True)
            return cast(str, parsed.chosen["sig_policy_id"].dotted)
        except (ValueError, TypeError, KeyError, AttributeError):
            return None


def _dictionary_value(name: str, value: object) -> str:
    """/Filter and /SubFilter must be PDF names: a string with the same text is a mismatch."""
    if name in ("/Filter", "/SubFilter") and not isinstance(value, generic.NameObject):
        return ""
    return str(value)


def capture(embedded: Any, *, dictionary_trusted: bool) -> PolicyInput:
    """Read the policy-relevant facts of a pyHanko ``EmbeddedPdfSignature`` (never raises)."""
    attributes: tuple[Attribute, ...] | None
    signature_algorithm = digest_algorithm = None
    digest_parameters = signature_parameters = None
    signer: bytes | None = None
    certificates: tuple[bytes, ...] = ()
    try:
        info = embedded.signer_info
        raw = info["signed_attrs"]
        attrs = cms.CMSAttributes.load(raw.untag().dump(), strict=True)
        attributes = tuple(
            Attribute(cast(str, a["type"].dotted), tuple(v.dump() for v in a["values"])) for a in attrs
        )
        signature_algorithm = cast(str, info["signature_algorithm"]["algorithm"].dotted)
        digest_algorithm = cast(str, info["digest_algorithm"]["algorithm"].dotted)
        digest_parameters = cast(bytes, info["digest_algorithm"]["parameters"].dump())
        signature_parameters = cast(bytes, info["signature_algorithm"]["parameters"].dump())
    except Exception:  # noqa: BLE001 - unreadable signed attributes are reported, never guessed
        attributes = None
    try:
        certificates = tuple(
            c.chosen.dump() for c in embedded.signed_data["certificates"] if c.name == "certificate"
        )
    except Exception:  # noqa: BLE001
        certificates = ()
    try:
        signer = embedded.signer_cert.dump()
    except Exception:  # noqa: BLE001 - no identifiable signer in the CMS
        signer = None
    dictionary: dict[str, str] | None = None
    forbidden: tuple[str, ...] = ()
    if dictionary_trusted:
        sig = embedded.sig_object
        dictionary = {
            name: _dictionary_value(name, sig[name])
            for name in ("/Filter", "/SubFilter", "/M")
            if name in sig
        }
        forbidden = tuple(name for name in FORBIDDEN_DICTIONARY_ENTRIES if name in sig)
    return PolicyInput(
        attributes,
        signature_algorithm,
        digest_algorithm,
        signer,
        certificates,
        dictionary,
        forbidden,
        digest_parameters,
        signature_parameters,
    )


# ------------------------------------------------------------------ result
class RuleName(enum.StrEnum):
    IDENTIFIER = "identifier"
    EXPECTED = "expected"
    FORMAT = "format"
    SUPPORT = "support"
    POLICY_HASH = "policy_hash"
    ATTRIBUTES = "attributes"
    SIGNING_CERTIFICATE = "signing_certificate"
    DICTIONARY = "dictionary"
    ALGORITHM = "algorithm"
    CERTIFICATE_PROFILE = "certificate_profile"
    TRUST_ANCHOR = "trust_anchor"
    POLICY_LIST = "policy_list"
    PERIOD = "period"
    DECLARED_TIME = "declared_time"


@dataclass(frozen=True, slots=True)
class RuleResult:
    rule: RuleName
    check: Check


@dataclass(frozen=True)
class PolicyEvidence:
    """Per-signature normative evidence kept in the sealed report (no personal data)."""

    check: Check  # the P0 ``policy`` dimension
    policy_oid: str | None = None
    policy_internal_id: str | None = None
    policy_version: str | None = None
    registry_sha256: str | None = None
    rules: tuple[RuleResult, ...] = ()
    diagnostics: tuple[str, ...] = field(default=())


@dataclass(frozen=True, slots=True)
class Expectation:
    """``expected_policy`` applied to this signature (only for expected targets, E6b)."""

    contract_id: str  # a public contract id; entries without one (1.0-1.2) never satisfy it


@dataclass(frozen=True, slots=True)
class CertificateFacts:
    key_usage: Check
    anchor_sha256: str | None  # anchor of the path the library validated


def _worst(results: Sequence[RuleResult]) -> Check:
    for status in (CheckStatus.FAILED, CheckStatus.INDETERMINATE):
        for r in results:
            if r.check.status is status:
                return r.check
    return Check.passed()


def _attr(values: Sequence[Attribute], oid: str) -> list[Attribute]:
    return [a for a in values if a.oid == oid]


@dataclass(frozen=True, slots=True)
class _PolicyId:
    oid: str
    hash_algorithm: str
    hash_parameters_null: bool
    hash_value: bytes
    qualifiers: tuple[str, ...]


def _parse_policy_id(value: bytes) -> _PolicyId:
    parsed = SignaturePolicyIdentifier.load(value, strict=True)
    if parsed.dump(force=True) != value:  # BER or non-minimal encodings are not DER
        raise ValueError("sigPolicyId is not DER")
    if parsed.name != "signature_policy_id":  # signaturePolicyImplied: no explicit policy
        raise ValueError("implied policy")
    spid = parsed.chosen
    digest = cast(algos.DigestInfo, spid["sig_policy_hash"])
    algorithm = cast(algos.DigestAlgorithm, digest["digest_algorithm"])
    qualifiers = spid["sig_policy_qualifiers"]
    names: tuple[str, ...] = ()
    if qualifiers.native is not None:
        names = tuple(cast(str, q["sig_policy_qualifier_id"].dotted) for q in qualifiers)
    raw_algorithm = algorithm.dump()
    return _PolicyId(
        oid=cast(str, spid["sig_policy_id"].dotted),
        hash_algorithm=cast(str, cast(Any, algorithm["algorithm"]).dotted),
        hash_parameters_null=raw_algorithm.endswith(b"\x05\x00"),
        hash_value=cast(bytes, digest["digest"].native),
        qualifiers=names,
    )


def _key_bits(cert: x509.Certificate) -> tuple[str, int]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ec", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448", 456
    return "other", 0


def _algorithm(policy: SignaturePolicy, data: PolicyInput, signer: x509.Certificate) -> RuleResult:
    """[N] PA 1.3 5.2.3.1.1.1-2: (algorithm, minimum key size) pairs. An algorithm the policy
    allows is never failed for lack of support in the Engine (the integrity dimension reports
    whether it could be verified)."""
    name = RuleName.ALGORITHM
    algorithm, digest = data.signature_algorithm, data.digest_algorithm
    if algorithm is None or digest is None:
        return RuleResult(name, Check.failed(POLICY_ALGORITHM_NOT_ALLOWED))
    if algorithm == _RSA_ENCRYPTION:  # rsaEncryption + digestAlgorithm (RFC 5652 §5.3)
        algorithm = _RSA_BY_DIGEST.get(digest, algorithm)
    allowed = dict(policy.signature_algorithms)
    if algorithm in _EDDSA_PREHASH and algorithm in allowed:
        return RuleResult(name, Check.indeterminate(POLICY_ALGORITHM_UNSUPPORTED))
    family, digests = _ALGORITHMS.get(algorithm, ("", frozenset[str]()))
    if digest not in digests:  # unknown algorithm or a digest it is not paired with
        return RuleResult(name, Check.failed(POLICY_ALGORITHM_NOT_ALLOWED))
    if family in ("ed25519", "ed448"):
        if data.signature_parameters is None or data.digest_parameters is None:
            return RuleResult(name, Check.indeterminate(POLICY_ALGORITHM_UNSUPPORTED))  # not captured
        if data.signature_parameters != b"" or data.digest_parameters != _EDDSA_DIGEST_PARAMETERS[digest]:
            return RuleResult(name, Check.failed(POLICY_ALGORITHM_NOT_ALLOWED))
    key_family, bits = _key_bits(signer)
    if key_family != family or algorithm not in allowed or bits < allowed[algorithm]:
        return RuleResult(name, Check.failed(POLICY_ALGORITHM_NOT_ALLOWED))
    return RuleResult(name, Check.passed())


def _signing_certificate(values: Sequence[Attribute], signer_der: bytes) -> RuleResult:
    """[N] Title 11 5.2.1.1.4: signingCertificateV2 references only the signer certificate. The
    ESSCertIDv2 hashAlgorithm DEFAULT sha256 is accepted absent or explicit (RFC 5035)."""
    name = RuleName.SIGNING_CERTIFICATE
    found = _attr(values, SIGNING_CERTIFICATE_V2_OID)
    if len(found) != 1 or len(found[0].values) != 1:
        return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_INVALID))
    try:
        parsed = tsp.SigningCertificateV2.load(found[0].values[0], strict=True)
        certs = parsed["certs"]
        if len(certs) != 1:
            return RuleResult(name, Check.failed(POLICY_SIGNING_CERTIFICATE_INVALID))
        cert_id = certs[0]
        hash_oid = cast(str, cert_id["hash_algorithm"]["algorithm"].dotted)
        hash_name = _HASH_BY_OID.get(hash_oid)
        if hash_name is None:
            return RuleResult(name, Check.failed(POLICY_SIGNING_CERTIFICATE_INVALID))
        expected = hashlib.new(hash_name, signer_der).digest()
        if not hmac.compare_digest(cast(bytes, cert_id["cert_hash"].native), expected):
            return RuleResult(name, Check.failed(POLICY_SIGNING_CERTIFICATE_INVALID))
        issuer_serial = cert_id["issuer_serial"]
        if issuer_serial.native is not None:
            signer = asn1_x509.Certificate.load(signer_der)
            serial_ok = issuer_serial["serial_number"].native == signer.serial_number
            names = [g.chosen for g in issuer_serial["issuer"] if g.name == "directory_name"]
            if not serial_ok or len(names) != 1 or names[0] != signer.issuer:
                return RuleResult(name, Check.failed(POLICY_SIGNING_CERTIFICATE_INVALID))
    except (ValueError, TypeError, KeyError, AttributeError):
        return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_INVALID))
    return RuleResult(name, Check.passed())


def _attributes(policy: SignaturePolicy, values: Sequence[Attribute]) -> RuleResult:
    """[N] A.14: mandatory and forbidden signed attributes; [I] Q-05: an attribute A.14 does not
    foresee cannot be judged (indeterminate). Duplicated types or multi-valued attributes are
    malformed (RFC 5652 §5.3, a set of attributes with one value each for these types)."""
    name = RuleName.ATTRIBUTES
    oids = [a.oid for a in values]
    if len(oids) != len(set(oids)) or any(len(a.values) != 1 for a in values):
        return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_INVALID))
    present = set(oids)
    if not set(policy.mandatory_signed_attributes) <= present:
        return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_MISSING))
    if present & set(policy.forbidden_signed_attributes):
        return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_FORBIDDEN))
    content_type = _attr(values, CONTENT_TYPE_OID)[0].values[0]
    try:
        if asn1_core.ObjectIdentifier.load(content_type, strict=True).dotted != "1.2.840.113549.1.7.1":
            return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_INVALID))
    except ValueError:
        return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_INVALID))
    if present - set(policy.mandatory_signed_attributes):
        return RuleResult(name, Check.indeterminate(POLICY_ATTRIBUTE_UNEXPECTED))
    return RuleResult(name, Check.passed())


def _policy_hash(policy: SignaturePolicy, pid: _PolicyId, diagnostics: list[str]) -> RuleResult:
    """[N] A.1 notes 1-3: sigPolicyHash = the PA's INTERNAL hash with SHA-256 (parameters absent
    recommended: NULL is only a diagnostic); at most one qualifier, a ``spuri``."""
    name = RuleName.POLICY_HASH
    if pid.hash_parameters_null:
        diagnostics.append("policy-hash-parameters-null")
    if pid.hash_algorithm != SHA256_OID or policy.hash_algorithm != SHA256_OID:
        return RuleResult(name, Check.failed(POLICY_HASH_ALGORITHM_INVALID))
    if pid.qualifiers and pid.qualifiers != (_SPURI_OID,):
        return RuleResult(name, Check.failed(POLICY_ATTRIBUTE_INVALID))
    if not hmac.compare_digest(pid.hash_value, bytes.fromhex(policy.internal_hash)):
        if hmac.compare_digest(pid.hash_value, bytes.fromhex(policy.file_sha256)):
            diagnostics.append("policy-file-hash-used")
        return RuleResult(name, Check.failed(POLICY_HASH_MISMATCH))
    return RuleResult(name, Check.passed())


def _dictionary(policy: SignaturePolicy, data: PolicyInput) -> RuleResult:
    """[N] A.18 and the PA extension 2.16.76.1.8.1: /Filter and /SubFilter exactly as mandated;
    /Cert, /R and /Prop_AuthType forbidden. Read from the dictionary as signed only."""
    name = RuleName.DICTIONARY
    if data.dictionary is None:
        return RuleResult(name, Check.indeterminate(POLICY_STRUCTURE_NOT_EVALUATED))
    if (
        data.dictionary.get("/Filter") != "/" + policy.pdf_filter
        or data.dictionary.get("/SubFilter") != "/" + policy.pdf_subfilter
    ):
        return RuleResult(name, Check.failed(POLICY_DICTIONARY_MISMATCH))
    if data.forbidden_entries:
        return RuleResult(name, Check.failed(POLICY_DICTIONARY_FORBIDDEN))
    return RuleResult(name, Check.passed())


def _certificate_profile(
    signer: x509.Certificate, facts: CertificateFacts, diagnostics: list[str]
) -> RuleResult:
    """D-11: a CA certificate is not an end-entity signer [I, RFC 5280 §4.2.1.9]; a key-usage
    failure is counted once, in ``key_usage`` (policy only indeterminate, plan §10.2). EKU
    (E7C-REV-01): absent is no restriction; present, it must include a signing-compatible purpose,
    otherwise the policy fails. The stricter LPA-signer EKU rule is not applied to holders."""
    name = RuleName.CERTIFICATE_PROFILE
    try:
        extensions = signer.extensions
        try:
            constraints = extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            constraints = None
        try:
            eku_extension = extensions.get_extension_for_class(x509.ExtendedKeyUsage)
            eku: list[str] | None = [o.dotted_string for o in eku_extension.value]
            eku_critical = eku_extension.critical
        except x509.ExtensionNotFound:
            eku, eku_critical = None, False
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        return RuleResult(name, Check.indeterminate(POLICY_CERTIFICATE_PROFILE))
    if constraints is not None and constraints.ca:
        return RuleResult(name, Check.failed(POLICY_CERTIFICATE_PROFILE))
    if eku is None:
        diagnostics.append("eku-absent")  # [I] RFC 5280: no restriction; Annex I expects clientAuth
    elif not set(eku) & _SIGNATURE_PURPOSES:
        # [N] RFC 5280 §4.2.1.12: a present EKU limits the certificate to the purposes it lists;
        # none of them covers signing documents, so the policy is never approved.
        return RuleResult(name, Check.failed(POLICY_CERTIFICATE_PROFILE))
    elif eku_critical:
        diagnostics.append("eku-critical")  # [I] Annex I: non-critical; RFC 5280 allows critical
    if facts.key_usage.status is not CheckStatus.PASSED:
        return RuleResult(name, Check.indeterminate(POLICY_CERTIFICATE_PROFILE))
    return RuleResult(name, Check.passed())


def _policy_list(policy: SignaturePolicy, context: PolicyContext | None, tref: dt.datetime) -> RuleResult:
    """D-05: an authenticated, accepted, current LPA is required; absence of normative evidence is
    never approval. Revocations accumulated in the accepted history count (E7B2-R01)."""
    name = RuleName.POLICY_LIST
    if context is None or not context.available or context.lpa is None:
        if context is not None and context.status is ContextStatus.NOT_AUTHENTICATED:
            code = POLICY_LIST_STALE if context.reason == "LPA_EXPIRED" else POLICY_LIST_NOT_AUTHENTICATED
            return RuleResult(name, Check.indeterminate(code))
        return RuleResult(name, Check.indeterminate(POLICY_LIST_UNAVAILABLE))
    if _revoked_at(policy, context, tref) is not None:
        return RuleResult(name, Check.indeterminate(POLICY_REVOKED))
    status = policy_status(policy, context.lpa, tref)
    if status is PolicyStatus.REVOKED:
        return RuleResult(name, Check.indeterminate(POLICY_REVOKED))
    if status is PolicyStatus.NOT_LISTED:
        return RuleResult(name, Check.indeterminate(POLICY_NOT_LISTED))
    if status is PolicyStatus.NOT_YET_VALID:
        return RuleResult(name, Check.failed(POLICY_PERIOD))
    if status is PolicyStatus.EXPIRED:
        return RuleResult(name, Check.indeterminate(POLICY_PERIOD))
    return RuleResult(name, Check.passed())


def _revoked_at(
    policy: SignaturePolicy, context: PolicyContext | None, tref: dt.datetime
) -> dt.datetime | None:
    if context is None or context.acceptance is None:
        return None
    for oid, revoked_at in context.acceptance.revocations:
        if oid == policy.oid and revoked_at <= tref:
            return revoked_at
    return None


def _period(policy: SignaturePolicy, tref: dt.datetime) -> RuleResult:
    """D-10 / plan §10.2: Tref before the signing period proves the signature predates it
    (failed); Tref after its end cannot prove when it was signed (indeterminate)."""
    start, end = policy.signing_period
    if tref < start:
        return RuleResult(RuleName.PERIOD, Check.failed(POLICY_PERIOD))
    if tref > end:
        return RuleResult(RuleName.PERIOD, Check.indeterminate(POLICY_PERIOD))
    return RuleResult(RuleName.PERIOD, Check.passed())


def declared_time(data: PolicyInput) -> dt.datetime | str | None:
    """``/M`` parsed (aware datetime), None when absent, "invalid" when unreadable."""
    if data.dictionary is None or "/M" not in data.dictionary:
        return None
    try:
        value = parse_pdf_date(data.dictionary["/M"], strict=True)
    except Exception:  # noqa: BLE001 - malformed declaration
        return "invalid"
    if value.tzinfo is None:  # [I] without a zone the instant is not determined
        return "invalid"
    return value


def _declared_time(
    policy: SignaturePolicy, data: PolicyInput, signer: x509.Certificate, tref: dt.datetime
) -> RuleResult:
    """DOC-ICP-15 v4.0 §6.12 / DOC-ICP-15.01 2.2.3.11 [N]: Tdec ∈ Ivu, Tref ∈ Ivu, Tdec < Tref.
    D-10: ``/M`` is the declared Tdec (unreliable source): a demonstrated inconsistency fails; a
    consistent one proves nothing about the real signing instant; an absent or unreadable one
    leaves the condition unevaluated (indeterminate). [I] /M has one-second resolution, so
    Tdec = Tref is accepted. Tref ∈ Ivu is the ``validity_period``/``revocation`` dimensions."""
    name = RuleName.DECLARED_TIME
    if data.dictionary is None:
        return RuleResult(name, Check.indeterminate(POLICY_STRUCTURE_NOT_EVALUATED))
    tdec = declared_time(data)
    if tdec is None:
        return RuleResult(name, Check.indeterminate(POLICY_DECLARED_TIME_ABSENT))
    if isinstance(tdec, str):
        return RuleResult(name, Check.indeterminate(POLICY_DECLARED_TIME_INVALID))
    if tdec > tref:
        return RuleResult(name, Check.failed(POLICY_DECLARED_TIME_INCONSISTENT))
    if not signer.not_valid_before_utc <= tdec <= signer.not_valid_after_utc:
        return RuleResult(name, Check.failed(POLICY_DECLARED_TIME_INCONSISTENT))
    if tdec < policy.signing_period[0]:  # [I] declares a signature under a policy not yet in force
        return RuleResult(name, Check.failed(POLICY_PERIOD))
    return RuleResult(name, Check.passed())


def evaluate(
    data: PolicyInput,
    *,
    certificate: CertificateFacts,
    expectation: Expectation | None,
    context: PolicyContext | None,
    tref: dt.datetime,
    registry: Sequence[SignaturePolicy] | None = None,
) -> PolicyEvidence:
    """The ``policy`` dimension of one signature. ``expectation`` is set only for the signatures
    ``expected_policy`` applies to (expected targets, E6b); the others are evaluated on what they
    declare. ``context`` is the normative context evaluated once at ``tref`` for the report."""
    entries = tuple(registry) if registry is not None else current_basis().registry
    reg_sha = registry_sha256(entries)
    if data.attributes is None:  # unreadable signed attributes: what they declare is unknown
        check = Check.indeterminate(POLICY_STRUCTURE_NOT_EVALUATED)
        return PolicyEvidence(check, registry_sha256=reg_sha, rules=(RuleResult(RuleName.IDENTIFIER, check),))
    found = _attr(data.attributes, SIG_POLICY_ID_OID)
    if not found:
        if expectation is not None:
            check = Check.failed(POLICY_EXPECTED_ABSENT)
        else:
            check = Check(CheckStatus.NOT_APPLICABLE, POLICY_ABSENT)
        return PolicyEvidence(check, registry_sha256=reg_sha, rules=(RuleResult(RuleName.IDENTIFIER, check),))
    try:
        if len(found) != 1 or len(found[0].values) != 1:
            raise ValueError("duplicated or multi-valued sigPolicyId")
        pid = _parse_policy_id(found[0].values[0])
    except (ValueError, TypeError, KeyError, AttributeError):
        check = Check.failed(POLICY_ATTRIBUTE_INVALID)
        return PolicyEvidence(check, registry_sha256=reg_sha, rules=(RuleResult(RuleName.IDENTIFIER, check),))
    policy = by_oid(pid.oid, entries)  # exact OID match, never a prefix

    def evidence(
        check: Check, rules: tuple[RuleResult, ...], diagnostics: tuple[str, ...] = ()
    ) -> PolicyEvidence:
        return PolicyEvidence(
            check,
            policy_oid=pid.oid,
            policy_internal_id=policy.internal_id if policy else None,
            policy_version=policy.version if policy else None,
            registry_sha256=reg_sha,
            rules=rules,
            diagnostics=diagnostics,
        )

    if expectation is not None and (
        policy is None or policy.contract_id is None or policy.contract_id != expectation.contract_id
    ):
        check = Check.failed(POLICY_UNEXPECTED)
        return evidence(check, (RuleResult(RuleName.EXPECTED, check),))
    if policy is None:
        # [D] E7C-REV-03: a declared but unknown policy OID (in or outside the ICP-Brasil arc) is
        # never judged and never "not applicable": indeterminate, so a global decision can never
        # read as an approval of a policy that was declared but not evaluated. The cryptographic
        # and PKIX dimensions stay independent. Lookup is always an exact OID match.
        check = Check.indeterminate(POLICY_UNKNOWN)
        return evidence(check, (RuleResult(RuleName.IDENTIFIER, check),))
    if policy.format != "PAdES":
        check = Check.failed(POLICY_FORMAT_MISMATCH)
        return evidence(check, (RuleResult(RuleName.FORMAT, check),))
    if Support.VALIDATION not in policy.support:
        revoked = _revoked_at(policy, context, tref) is not None or (
            context is not None
            and context.lpa is not None
            and policy_status(policy, context.lpa, tref) is PolicyStatus.REVOKED
        )
        check = Check.indeterminate(POLICY_REVOKED if revoked else POLICY_NOT_IMPLEMENTED)
        return evidence(check, (RuleResult(RuleName.SUPPORT, check),))
    diagnostics: list[str] = []
    results: list[RuleResult] = [_policy_hash(policy, pid, diagnostics), _attributes(policy, data.attributes)]
    signer: x509.Certificate | None = None
    if data.signer_certificate is not None:
        try:
            signer = x509.load_der_x509_certificate(data.signer_certificate)
        except (ValueError, x509.InvalidVersion):  # InvalidVersion is not a ValueError (E10.4)
            signer = None
    if signer is None or data.signer_certificate not in data.certificates:
        results.append(
            RuleResult(RuleName.SIGNING_CERTIFICATE, Check.failed(POLICY_SIGNER_CERTIFICATE_ABSENT))
        )
    else:
        assert data.signer_certificate is not None  # noqa: S101 - narrowed above
        results.append(_signing_certificate(data.attributes, data.signer_certificate))
    results.append(_dictionary(policy, data))
    if signer is not None:
        results.append(_algorithm(policy, data, signer))
        results.append(_certificate_profile(signer, certificate, diagnostics))
    if certificate.anchor_sha256 is None:
        results.append(RuleResult(RuleName.TRUST_ANCHOR, Check.indeterminate(POLICY_TRUST_NOT_EVALUATED)))
    elif not any(hmac.compare_digest(certificate.anchor_sha256, a) for a in policy.trust_anchors):
        results.append(RuleResult(RuleName.TRUST_ANCHOR, Check.failed(POLICY_TRUST_ANCHOR_NOT_ALLOWED)))
    else:
        results.append(RuleResult(RuleName.TRUST_ANCHOR, Check.passed()))
    results.append(_policy_list(policy, context, tref))
    results.append(_period(policy, tref))
    if signer is not None:
        results.append(_declared_time(policy, data, signer, tref))
    return evidence(_worst(results), tuple(results), tuple(diagnostics))
