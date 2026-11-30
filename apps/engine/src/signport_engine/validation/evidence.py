# SPDX-License-Identifier: AGPL-3.0-or-later
"""Complementary classification of revocation evidence (E5a, decision D2).

pyhanko-certvalidator decides; this module only CLASSIFIES, so that a non-passing revocation
result can say *why* (revoked / evidence unavailable / evidence invalid) and so that the
combined result can be DOWNGRADED. It can never promote a result:

- with ``CRL_OR_OCSP_REQUIRED`` the library stops at the first source that says "good"; a
  valid OCSP "good" therefore hides a valid CRL that lists the certificate as revoked
  (observed in spike S1). Here every authentic, applicable item is inspected, and any proof
  of revocation wins;
- an INVALID item (bad signature, wrong issuer, unauthorised responder, outside its window,
  unsupported scope) never proves revocation; it only explains an indeterminate result.

Classification of one item for certificate ``C`` issued by ``I`` at instant ``t``:

1. Relevance: a CRL from C's issuer whose issuing distribution point (if any) covers C; an OCSP
   response with a single response whose CertID (issuer name hash, issuer key hash, serial)
   matches C and I. Anything else is ignored for C.
2. INVALID (never proves anything): bad or weak signature; CRL not signed by I; OCSP responder
   not I and not a delegated responder (included in the response, directly issued by I, EKU
   id-kp-OCSPSigning, valid at t, and, without id-pkix-ocsp-nocheck, shown not revoked by an
   authentic CRL from I; CRLs only, so no recursion); unknown critical extensions; delta,
   indirect or reason-partitioned CRLs; removeFromCRL in a base CRL; incoherent dates
   (nextUpdate <= thisUpdate, revocation after thisUpdate, producedAt before thisUpdate).
3. Authentic items are then read with revocationDate as the reference (invalidityDate is kept
   only as a diagnostic):
   - revocationDate <= t, reason not certificateHold -> REVOKED (permanent). Proven by ANY
     authentic item, even stale or issued after t: such an item gives retrospective information
     about revocation; it does not prove when a signature was produced and is not PAdES-LT/LTA;
   - certificateHold with revocationDate <= t -> SUSPENDED only when the item is applicable at
     t; otherwise NOT_CURRENT (a hold is temporary and never invalidates indefinitely);
   - not revoked at t -> GOOD when applicable at t (thisUpdate <= t <= nextUpdate, producedAt
     <= t), otherwise NOT_CURRENT (a stale item never proves the absence of revocation);
   - OCSP "unknown" applicable at t -> UNKNOWN.
4. Per certificate: REVOKED wins over everything (a proven permanent revocation prevails over a
   conflicting "good"); SUSPENDED together with GOOD is a CONFLICT (not a proven revocation);
   then SUSPENDED, GOOD, UNKNOWN, INVALID, NOT_CURRENT; nothing relevant -> UNAVAILABLE.
"""

import datetime as dt
import hashlib
import itertools
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from asn1crypto import keys as asn1_keys
from asn1crypto import ocsp as asn1_ocsp
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import ocsp
from cryptography.x509.oid import CRLEntryExtensionOID, ExtendedKeyUsageOID, ExtensionOID

_WEAK_HASHES = (hashes.MD5, hashes.SHA1)
_KNOWN_CRITICAL_CRL_EXTENSIONS = frozenset({ExtensionOID.ISSUING_DISTRIBUTION_POINT})
_OCSP_HASHES: dict[str, type[hashes.HashAlgorithm]] = {
    "sha1": hashes.SHA1,  # CertID hashing only (RFC 6960 default); not a signature hash
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}


class Status(StrEnum):
    """Classification of the evidence for one certificate."""

    REVOKED = "revoked"  # authentic proof of PERMANENT revocation at or before t
    SUSPENDED = "suspended"  # authentic certificateHold applicable at t (not permanent)
    CONFLICT = "conflict"  # applicable hold and applicable "good" from different sources
    GOOD = "good"  # authentic, applicable at t, not revoked at t
    UNKNOWN = "unknown"  # authentic, applicable OCSP "unknown"
    INVALID = "invalid"  # not authentic, not authorised, out of scope, unsupported or incoherent
    NOT_CURRENT = "not_current"  # authentic but not applicable at t (stale, issued after t, no nextUpdate)
    UNAVAILABLE = "unavailable"  # no relevant evidence at all


# Precedence of findings for ONE certificate (any permanent revocation wins over "good").
_CERT_ORDER = (
    Status.REVOKED,
    Status.SUSPENDED,
    Status.GOOD,
    Status.UNKNOWN,
    Status.INVALID,
    Status.NOT_CURRENT,
)
# Precedence for the PATH (the weakest certificate determines the result).
_PATH_ORDER = (
    Status.REVOKED,
    Status.SUSPENDED,
    Status.CONFLICT,
    Status.INVALID,
    Status.NOT_CURRENT,
    Status.UNKNOWN,
    Status.UNAVAILABLE,
)


@dataclass(frozen=True, slots=True)
class CertificateEvidence:
    subject: str  # for diagnostics only; never logged with personal data
    status: Status
    reasons: tuple[str, ...]  # includes diagnostics such as invalidityDate observations


@dataclass(frozen=True, slots=True)
class PathEvidence:
    """Classification of every non-anchor certificate of the path, end entity first."""

    certificates: tuple[CertificateEvidence, ...]

    @property
    def status(self) -> Status:
        statuses = [c.status for c in self.certificates]
        for candidate in _PATH_ORDER:
            if candidate in statuses:
                return candidate
        return Status.GOOD if statuses else Status.UNAVAILABLE


@dataclass(frozen=True, slots=True)
class _Finding:
    status: Status
    reason: str
    diagnostics: tuple[str, ...] = ()


def _utc(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo else value.replace(tzinfo=dt.UTC)


def _verify(
    public_key: object, signature: bytes, data: bytes, algorithm: hashes.HashAlgorithm | None
) -> bool:
    if algorithm is None or isinstance(algorithm, _WEAK_HASHES):
        return False
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, data, padding.PKCS1v15(), algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, data, ec.ECDSA(algorithm))
        else:
            return False
    except InvalidSignature:
        return False
    return True


def _key_bits(cert: x509.Certificate) -> bytes:
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return bytes(asn1_keys.PublicKeyInfo.load(spki)["public_key"].contents[1:])


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _crl_dp_names(cert: x509.Certificate) -> set[str]:
    try:
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return set()
    return {
        n.value for p in points for n in (p.full_name or []) if isinstance(n, x509.UniformResourceIdentifier)
    }


def _not_current(
    this_update: dt.datetime, next_update: dt.datetime | None, t: dt.datetime, kind: str
) -> _Finding | None:
    """None when the item is applicable at t; otherwise why it is NOT CURRENT for t."""
    if next_update is None:
        return _Finding(Status.NOT_CURRENT, f"{kind}-no-next-update")
    if this_update > t:
        return _Finding(Status.NOT_CURRENT, f"{kind}-issued-after-instant")
    if t > _utc(next_update):
        return _Finding(Status.NOT_CURRENT, f"{kind}-stale")
    return None


def _revocation_outcome(
    revoked_at: dt.datetime | None,
    hold: bool,
    applicable: _Finding | None,
    t: dt.datetime,
    kind: str,
    diagnostics: tuple[str, ...],
) -> _Finding | None:
    """Shared CRL/OCSP rule. ``applicable`` is None when the item is applicable at t.

    - revocationDate (not invalidityDate) is the reference: revoked at t iff revocationDate <= t;
    - a permanent revocation is proven by ANY authentic item, current or not;
    - a hold is temporary: it counts only when the item is applicable at t.
    Returns None when the item says the certificate was not revoked at t.
    """
    if revoked_at is None or revoked_at > t:
        return None
    if not hold:
        return _Finding(Status.REVOKED, f"{kind}-revoked", diagnostics)
    if applicable is None:
        return _Finding(Status.SUSPENDED, f"{kind}-hold", diagnostics)
    return _Finding(Status.NOT_CURRENT, f"{kind}-hold-not-applicable", diagnostics)


def _assess_crl(
    crl: x509.CertificateRevocationList, cert: x509.Certificate, issuer: x509.Certificate, t: dt.datetime
) -> _Finding | None:
    if crl.issuer != cert.issuer:
        return None  # not about this certificate (indirect CRLs are not supported)
    try:
        idp = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        idp = None
    if idp is not None:
        if idp.only_contains_user_certs and _is_ca(cert):
            return None
        if idp.only_contains_ca_certs and not _is_ca(cert):
            return None
        if idp.full_name:
            names = {n.value for n in idp.full_name if isinstance(n, x509.UniformResourceIdentifier)}
            if not names & _crl_dp_names(cert):
                return None  # a partition that does not cover this certificate
    # authenticity, authorisation, scope and supported extensions
    if not crl.is_signature_valid(issuer.public_key()):  # type: ignore[arg-type]
        return _Finding(Status.INVALID, "crl-signature")
    if isinstance(crl.signature_hash_algorithm, _WEAK_HASHES) or crl.signature_hash_algorithm is None:
        return _Finding(Status.INVALID, "crl-weak-hash")
    if idp is not None and (idp.indirect_crl or idp.only_some_reasons or idp.only_contains_attribute_certs):
        return _Finding(Status.INVALID, "crl-unsupported-scope")
    for ext in crl.extensions:
        if ext.oid == ExtensionOID.DELTA_CRL_INDICATOR:
            return _Finding(Status.INVALID, "crl-delta-unsupported")
        if ext.critical and ext.oid not in _KNOWN_CRITICAL_CRL_EXTENSIONS:
            return _Finding(Status.INVALID, "crl-unknown-critical-extension")
    this_update, next_update = _utc(crl.last_update_utc), crl.next_update_utc
    if next_update is not None and _utc(next_update) <= this_update:
        return _Finding(Status.INVALID, "crl-incoherent-dates")
    entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    applicable = _not_current(this_update, next_update, t, "crl")
    if entry is None:
        return applicable or _Finding(Status.GOOD, "crl-not-listed")
    for ext in entry.extensions:
        if ext.critical and ext.oid not in (CRLEntryExtensionOID.CRL_REASON,):
            return _Finding(Status.INVALID, "crl-entry-unknown-critical-extension")
    try:
        reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    except x509.ExtensionNotFound:
        reason = None
    if reason is x509.ReasonFlags.remove_from_crl:
        return _Finding(Status.INVALID, "crl-remove-from-crl-in-base-crl")  # delta CRLs unsupported
    revoked_at = _utc(entry.revocation_date_utc)
    if revoked_at > this_update:
        return _Finding(Status.INVALID, "crl-incoherent-dates")  # revoked after the CRL was issued
    diagnostics = _invalidity_diagnostics(entry, revoked_at, t)
    outcome = _revocation_outcome(
        revoked_at, reason is x509.ReasonFlags.certificate_hold, applicable, t, "crl", diagnostics
    )
    if outcome is not None:
        return outcome
    # listed with a revocation date after t: not revoked at t
    if applicable is not None:
        return _Finding(applicable.status, applicable.reason, diagnostics)
    return _Finding(Status.GOOD, "crl-revoked-after-instant", diagnostics)


def _invalidity_diagnostics(
    entry: x509.RevokedCertificate, revoked_at: dt.datetime, t: dt.datetime
) -> tuple[str, ...]:
    """invalidityDate is diagnostic only: it never moves the formal revocation date (E7 may)."""
    try:
        invalid_since = _utc(
            entry.extensions.get_extension_for_class(x509.InvalidityDate).value.invalidity_date_utc
        )
    except x509.ExtensionNotFound:
        return ()
    out = ["invalidity-date-precedes-revocation"] if invalid_since < revoked_at else []
    if invalid_since <= t < revoked_at:
        out.append("invalidity-date-before-instant")
    return tuple(out)


def _ocsp_cert_id_matches(
    single: ocsp.OCSPSingleResponse, cert: x509.Certificate, issuer: x509.Certificate
) -> bool:
    if single.serial_number != cert.serial_number:
        return False
    algo = _OCSP_HASHES.get(single.hash_algorithm.name)
    if algo is None:
        return False

    def digest(data: bytes) -> bytes:
        h = hashes.Hash(algo())
        h.update(data)
        return h.finalize()

    return single.issuer_name_hash == digest(issuer.subject.public_bytes()) and (
        single.issuer_key_hash == digest(_key_bits(issuer))
    )


def _responder_not_revoked(
    responder: x509.Certificate,
    issuer: x509.Certificate,
    crls: Sequence[x509.CertificateRevocationList],
    t: dt.datetime,
) -> str | None:
    """A delegated responder without id-pkix-ocsp-nocheck must itself be checked. Only CRLs are
    consulted (never OCSP), so there is no recursion. Returns why it is unusable, or None."""
    try:
        responder.extensions.get_extension_for_class(x509.OCSPNoCheck)
        return None
    except x509.ExtensionNotFound:
        pass
    findings = [f for c in crls if (f := _assess_crl(c, responder, issuer, t)) is not None]
    statuses = {f.status for f in findings}
    if Status.REVOKED in statuses or Status.SUSPENDED in statuses:
        return "ocsp-responder-revoked"
    if Status.GOOD in statuses:
        return None
    return "ocsp-responder-revocation-unknown"


def _ocsp_responder(
    resp: ocsp.OCSPResponse,
    issuer: x509.Certificate,
    crls: Sequence[x509.CertificateRevocationList],
    t: dt.datetime,
) -> tuple[x509.Certificate | None, str]:
    """The authorised signer of ``resp`` for certificates issued by ``issuer``, and a reason."""

    def is_named(candidate: x509.Certificate) -> bool:
        if resp.responder_name is not None:
            return resp.responder_name == candidate.subject
        return resp.responder_key_hash == hashlib.sha1(_key_bits(candidate)).digest()  # noqa: S324 - RFC 6960 KeyHash

    if is_named(issuer):
        return issuer, ""
    reason = "ocsp-unauthorised-responder"
    for candidate in resp.certificates:
        if not is_named(candidate):
            continue
        try:
            candidate.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature):
            continue
        try:
            eku = candidate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            continue
        if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
            continue
        if not _utc(candidate.not_valid_before_utc) <= t <= _utc(candidate.not_valid_after_utc):
            reason = "ocsp-responder-outside-validity"
            continue
        problem = _responder_not_revoked(candidate, issuer, crls, t)
        if problem is not None:
            reason = problem
            continue
        return candidate, ""
    return None, reason


def _ocsp_has_critical_extensions(resp: ocsp.OCSPResponse) -> bool:
    """Any critical response or single-response extension (none is supported). cryptography only
    exposes the first single response's extensions, so asn1crypto reads all of them."""
    basic = asn1_ocsp.OCSPResponse.load(resp.public_bytes(Encoding.DER))["response_bytes"]["response"].parsed
    tbs = basic["tbs_response_data"]
    exts = list(tbs["response_extensions"] or [])
    for single in tbs["responses"]:
        exts.extend(single["single_extensions"] or [])
    return any(bool(ext["critical"].native) for ext in exts)


def _assess_ocsp(
    resp: ocsp.OCSPResponse,
    cert: x509.Certificate,
    issuer: x509.Certificate,
    crls: Sequence[x509.CertificateRevocationList],
    t: dt.datetime,
) -> list[_Finding]:
    singles = [s for s in resp.responses if _ocsp_cert_id_matches(s, cert, issuer)]
    if not singles:
        return []
    if _ocsp_has_critical_extensions(resp):
        return [_Finding(Status.INVALID, "ocsp-unknown-critical-extension")]
    responder, reason = _ocsp_responder(resp, issuer, crls, t)
    if responder is None:
        return [_Finding(Status.INVALID, reason)]
    if not _verify(
        responder.public_key(), resp.signature, resp.tbs_response_bytes, resp.signature_hash_algorithm
    ):
        return [_Finding(Status.INVALID, "ocsp-signature")]
    produced = _utc(resp.produced_at_utc)
    findings: list[_Finding] = []
    for single in singles:
        this_update, next_update = _utc(single.this_update_utc), single.next_update_utc
        revoked_at = single.revocation_time_utc
        if (
            (next_update is not None and _utc(next_update) < this_update)
            or produced < this_update
            or (revoked_at is not None and _utc(revoked_at) > this_update)
        ):
            findings.append(_Finding(Status.INVALID, "ocsp-incoherent-dates"))
            continue
        applicable = _not_current(this_update, next_update, t, "ocsp")
        if applicable is None and produced > t:
            applicable = _Finding(Status.NOT_CURRENT, "ocsp-issued-after-instant")
        status = single.certificate_status
        if status is ocsp.OCSPCertStatus.REVOKED:
            # a "revoked" without a time is never read as "good": treat it as revoked at thisUpdate
            when = _utc(revoked_at) if revoked_at is not None else this_update
            hold = single.revocation_reason is x509.ReasonFlags.certificate_hold
            outcome = _revocation_outcome(when, hold, applicable, t, "ocsp", ())
            if outcome is not None:
                findings.append(outcome)
                continue
        if applicable is not None:
            findings.append(applicable)
        elif status is ocsp.OCSPCertStatus.UNKNOWN:
            findings.append(_Finding(Status.UNKNOWN, "ocsp-unknown"))
        elif status is ocsp.OCSPCertStatus.GOOD:
            findings.append(_Finding(Status.GOOD, "ocsp-good"))
        else:  # revoked after t, applicable at t: not revoked at t
            findings.append(_Finding(Status.GOOD, "ocsp-revoked-after-instant"))
    return findings


def _combine(findings: Sequence[_Finding], malformed: int) -> tuple[Status, tuple[str, ...]]:
    reasons = tuple(sorted({r for f in findings for r in (f.reason, *f.diagnostics)}))
    reasons += ("malformed-evidence",) if malformed else ()
    statuses = {f.status for f in findings}
    if Status.REVOKED in statuses:  # permanent revocation prevails over any "good"
        return Status.REVOKED, reasons
    if Status.SUSPENDED in statuses and Status.GOOD in statuses:
        return Status.CONFLICT, reasons  # a hold versus a "good": not a proven revocation
    for candidate in _CERT_ORDER[1:]:
        if candidate in statuses:
            return candidate, reasons
    # nothing relevant: malformed items may have been meant for this certificate
    return (Status.INVALID if malformed else Status.UNAVAILABLE), reasons


def classify_path(
    path: Sequence[x509.Certificate],
    *,
    crls: Sequence[bytes],
    ocsps: Sequence[bytes],
    moment: dt.datetime,
) -> PathEvidence:
    """Classify revocation evidence for ``path`` = [end entity, ..., last certificate before the
    anchor, anchor]. The anchor itself is never checked for revocation."""
    t = _utc(moment)
    parsed_crls: list[x509.CertificateRevocationList] = []
    parsed_ocsps: list[ocsp.OCSPResponse] = []
    malformed = 0
    for der in crls:
        try:
            parsed_crls.append(x509.load_der_x509_crl(der))
        except ValueError:
            malformed += 1
    for der in ocsps:
        try:
            resp = ocsp.load_der_ocsp_response(der)
        except ValueError:
            malformed += 1
            continue
        if resp.response_status is not ocsp.OCSPResponseStatus.SUCCESSFUL:
            malformed += 1
            continue
        parsed_ocsps.append(resp)
    results: list[CertificateEvidence] = []
    for cert, issuer in itertools.pairwise(path):
        findings: list[_Finding] = []
        for crl in parsed_crls:
            found = _assess_crl(crl, cert, issuer, t)
            if found is not None:
                findings.append(found)
        for resp in parsed_ocsps:
            try:
                findings.extend(_assess_ocsp(resp, cert, issuer, parsed_crls, t))
            except ValueError:
                findings.append(_Finding(Status.INVALID, "ocsp-malformed"))
        status, reasons = _combine(findings, malformed)
        results.append(CertificateEvidence(cert.subject.rfc4514_string(), status, reasons))
    return PathEvidence(tuple(results))
