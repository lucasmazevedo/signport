# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signatures already present in a PDF the Engine is about to sign (E6a).

Everything is read through pyHanko's object model (reader, historical resolvers,
``EmbeddedPdfSignature``, ``FieldMDPSpec``, diff analysis); there is no byte-level parser.

Before preparing (``inspect_prior_signatures``), for every filled signature field:
- limits first (revisions, fields, hierarchy depth and cycles, number of signatures), before
  any CMS is parsed;
- STRUCTURE: /ByteRange of four integers ``[0, a, b, c]`` with ``0 < a < b``, ``c > 0`` and
  ``b + c <= len(pdf)`` (ordered, non-overlapping, inside the file); pyHanko coverage
  ``ENTIRE_FILE``/``ENTIRE_REVISION`` (gap = exactly the hex /Contents, revision covered);
  the signature object is not redefined after the revision that introduced it;
- CRYPTOGRAPHIC integrity (not trust): CMS signature over the signed attributes and
  ``messageDigest`` = ByteRange digest; for /DocTimeStamp, the token's signature and its
  ``messageImprint`` = ByteRange digest. A valid timestamp token proves integrity only, never
  temporal trust;
- RESTRICTIONS read from the revision the signature protects (E6-R01), never from a later
  definition: the /Reference entries of the signature object (DocMDP, FieldMDP; one of each at
  most, ``/UR``/``/UR3`` usage rights ignored, anything else refused), the field's /Lock
  (/Action + /Fields, /P), and whether /Perms /DocMDP pointed to this signature at that revision.
  The current /Perms /DocMDP must still point to the same certification signature;
- IDENTITY (E6-R02): full field name, field reference, signature object reference,
  /ByteRange, signed revision, SHA-256 of the CMS and kind;
- the changes already present after each signature are permitted by that signature.

``check_new_field`` applies the cumulative constraints to the NEW field. The post-condition
``verify_prior_signatures`` runs on the prepared PDF, the finalized PDF and before recovery
adopts an artifact: same prior signatures (identities), each still intact, and the diff
analysis of everything appended after it — for its /Reference FieldMDP AND its /Lock, with its
own DocMDP — is not a forbidden or unclassified change.

Fail-closed, not omniscient: an unknown, suspicious or unanalysable change is refused, but the
diff analysis is pyHanko's heuristic and cannot guarantee that every possible PDF manipulation
is detected.
"""

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from io import BytesIO
from typing import Any

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY, ModificationLevel, SuspiciousModification
from pyhanko.sign.fields import FieldMDPSpec, MDPPerm, enumerate_sig_fields
from pyhanko.sign.validation.generic_cms import validate_sig_integrity
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko.sign.validation.status import SignatureCoverageLevel

MAX_PRIOR_SIGNATURES = 20
MAX_REVISIONS = 64
MAX_FIELDS = 10_000
MAX_FIELD_DEPTH = 32
_COVERED = (SignatureCoverageLevel.ENTIRE_FILE, SignatureCoverageLevel.ENTIRE_REVISION)
_USAGE_RIGHTS = ("/UR", "/UR3")

__all__ = [
    "PriorSignature",
    "PriorSignatureError",
    "SignatureIdentity",
    "SignedDocument",
    "check_new_field",
    "field_names",
    "inspect_prior_signatures",
    "verify_prior_signatures",
]


class PriorSignatureError(Exception):
    """A prior signature, or the change the Engine would make, is not acceptable. The message
    is safe to return to the caller (no document content)."""


@dataclass(frozen=True, slots=True)
class SignatureIdentity:
    """What makes a prior signature THE same signature (E6-R02)."""

    field_name: str
    field_ref: tuple[int, int]
    value_ref: tuple[int, int]
    byte_range: tuple[int, int, int, int]
    signed_revision: int
    cms_sha256: str
    kind: str  # "approval" | "certification" | "document-timestamp"


@dataclass(frozen=True, slots=True)
class PriorSignature:
    identity: SignatureIdentity
    docmdp: MDPPerm | None  # certification DocMDP (/Reference), at the signed revision
    lock_p: MDPPerm | None  # /Lock /P of the field, at the signed revision
    fieldmdp: FieldMDPSpec | None  # /Reference FieldMDP, at the signed revision
    lock: FieldMDPSpec | None  # /Lock of the field, at the signed revision (pyHanko ignores it, B9)

    @property
    def field_name(self) -> str:
        return self.identity.field_name

    @property
    def kind(self) -> str:
        return self.identity.kind

    @property
    def own_docmdp(self) -> MDPPerm | None:
        """The DocMDP this signature itself imposes on everything appended after it."""
        levels = [p for p in (self.docmdp, self.lock_p) if p is not None]
        return min(levels, key=lambda p: p.value) if levels else None

    def locks(self) -> tuple[FieldMDPSpec, ...]:
        return tuple(s for s in (self.fieldmdp, self.lock) if s is not None)


@dataclass(frozen=True, slots=True)
class SignedDocument:
    signatures: tuple[PriorSignature, ...]
    field_names: frozenset[str]  # every fully qualified field name, signature or not

    @property
    def identities(self) -> tuple[SignatureIdentity, ...]:
        return tuple(s.identity for s in self.signatures)

    @property
    def cumulative_docmdp(self) -> MDPPerm | None:
        """The strictest DocMDP in force: certification and every signed field's /Lock /P."""
        levels = [p for s in self.signatures for p in (s.docmdp, s.lock_p) if p is not None]
        return min(levels, key=lambda p: p.value) if levels else None


def _reader(pdf: bytes) -> PdfFileReader:
    try:
        reader = PdfFileReader(BytesIO(pdf), strict=True)
        if reader.encrypted:
            raise PriorSignatureError("encrypted PDFs are not supported")
        if reader.xrefs.total_revisions > MAX_REVISIONS:
            raise PriorSignatureError("too many revisions")
        if reader.xrefs.hybrid_xrefs_present:
            raise PriorSignatureError("hybrid cross-reference documents are not supported")
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - any parse failure of untrusted input
        raise PriorSignatureError("PDF is malformed") from None
    return reader


def field_names(reader: PdfFileReader) -> frozenset[str]:
    """Every fully qualified field name in /AcroForm (terminal and non-terminal), with limits on
    the number of fields and the depth, and refusal of cycles and of malformed entries (a
    /Fields or /Kids entry that is not an indirect reference to a dictionary): pyHanko would
    skip some of them when reading and assert on them when writing (E6-R06)."""
    names: set[str] = set()
    try:
        acroform = reader.root.get("/AcroForm")
        if acroform is None:
            return frozenset()
        roots = acroform.get_object().get("/Fields")
        if roots is None:
            return frozenset()
    except Exception:  # noqa: BLE001
        raise PriorSignatureError("form fields could not be read") from None
    seen: set[object] = set()
    visited = 0

    def walk(items: object, parent: str, depth: int) -> Iterator[str]:
        nonlocal visited
        if depth > MAX_FIELD_DEPTH:
            raise PriorSignatureError("form field hierarchy too deep")
        if isinstance(items, generic.IndirectObject):
            items = items.get_object()
        if not isinstance(items, generic.ArrayObject):
            raise PriorSignatureError("malformed form field list")
        for ref in items:
            if not isinstance(ref, generic.IndirectObject):
                raise PriorSignatureError("malformed form field reference")
            if ref.reference in seen:
                raise PriorSignatureError("circular form field hierarchy")
            seen.add(ref.reference)
            visited += 1
            if visited > MAX_FIELDS:
                raise PriorSignatureError("too many form fields")
            node = ref.get_object()
            if not isinstance(node, generic.DictionaryObject):
                raise PriorSignatureError("malformed form field reference")
            partial = node.get("/T")
            name = parent
            if partial is not None:
                name = f"{parent}.{partial}" if parent else str(partial)
                yield name
            kids = node.get("/Kids")
            if kids is not None:
                yield from walk(kids, name, depth + 1)

    try:
        names.update(walk(roots, "", 0))
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001
        raise PriorSignatureError("form fields could not be read") from None
    return frozenset(names)


def _mdp(value: object) -> MDPPerm:
    try:
        return MDPPerm(int(value))  # type: ignore[call-overload]
    except (TypeError, ValueError):
        raise PriorSignatureError("invalid or unknown DocMDP permission level") from None


def _ref(obj: object) -> tuple[int, int]:
    if not isinstance(obj, generic.IndirectObject):
        raise PriorSignatureError("expected an indirect reference")
    return obj.idnum, obj.generation


def _byte_range(sig: EmbeddedPdfSignature, size: int) -> tuple[int, int, int, int]:
    """Ordered, non-overlapping, inside the file (E4 rules); the gap/coverage are pyHanko's."""
    raw = sig.byte_range
    if not isinstance(raw, generic.ArrayObject) or len(raw) != 4:
        raise PriorSignatureError("a prior signature ByteRange is not four integers")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in raw):
        raise PriorSignatureError("a prior signature ByteRange is not four integers")
    start, first, second, length = (int(v) for v in raw)
    if start != 0 or first <= 0 or second <= first or length <= 0 or second + length > size:
        raise PriorSignatureError("a prior signature ByteRange is out of order or out of bounds")
    return start, first, second, length


def _integrity(sig: EmbeddedPdfSignature) -> None:
    """CMS signature and messageDigest bound to the ByteRange digest; no trust involved."""
    try:
        signer_cert = sig.signer_cert
    except Exception:  # noqa: BLE001 - CMS without a usable signer certificate
        raise PriorSignatureError(
            "prior signature integrity cannot be verified (no signer certificate)"
        ) from None
    try:
        encap: Any = sig.signed_data["encap_content_info"]
        content_type = encap["content_type"].native
        if sig.sig_object_type == "/DocTimeStamp":
            if content_type != "tst_info":
                raise PriorSignatureError("document timestamp does not carry a timestamp token")
            econtent = encap["content"]
            digest = hashlib.new(sig.md_algorithm, econtent.contents).digest()
            intact, valid = validate_sig_integrity(sig.signer_info, signer_cert, "tst_info", digest)
            imprint = econtent.parsed["message_imprint"]["hashed_message"].native
            intact = intact and imprint == sig.compute_digest()
        else:
            if content_type != "data" or encap["content"].native is not None:
                raise PriorSignatureError("prior signature is not a detached CMS over id-data")
            intact, valid = validate_sig_integrity(sig.signer_info, signer_cert, "data", sig.compute_digest())
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - malformed CMS, unsupported or weak algorithm
        raise PriorSignatureError("prior signature integrity cannot be verified") from None
    if not intact:
        raise PriorSignatureError("prior signature does not match the signed bytes (tampered)")
    if not valid:
        raise PriorSignatureError("prior signature value is invalid")


def _references(sig_object: generic.DictionaryObject) -> tuple[MDPPerm | None, FieldMDPSpec | None]:
    """DocMDP and FieldMDP from the signature's /Reference (at most one of each)."""
    docmdp: MDPPerm | None = None
    fieldmdp: FieldMDPSpec | None = None
    seen: set[str] = set()
    refs = sig_object.get("/Reference")
    if refs is None:
        return None, None
    refs = refs.get_object()
    if not isinstance(refs, generic.ArrayObject):
        raise PriorSignatureError("signature /Reference is not an array")
    for entry in refs:
        entry = entry.get_object()
        if not isinstance(entry, generic.DictionaryObject):
            raise PriorSignatureError("signature /Reference entry is not a dictionary")
        method = str(entry.get("/TransformMethod"))
        if method in _USAGE_RIGHTS:
            continue
        if method in seen or method not in ("/DocMDP", "/FieldMDP"):
            raise PriorSignatureError("ambiguous or unknown signature /Reference")
        seen.add(method)
        params = entry.get("/TransformParams")
        params = params.get_object() if params is not None else generic.DictionaryObject()
        if method == "/DocMDP":
            docmdp = _mdp(params.get("/P", 2))  # /P defaults to 2 (ISO 32000-1, Table 254)
        else:
            fieldmdp = FieldMDPSpec.from_pdf_object(params)
    return docmdp, fieldmdp


def _describe(
    reader: PdfFileReader, sig: EmbeddedPdfSignature, field_ref: generic.IndirectObject, kind: str, size: int
) -> PriorSignature:
    """Restrictions as defined in the revision this signature protects (E6-R01)."""
    revision = sig.signed_revision
    value_ref = sig.sig_field.raw_get("/V")
    if not isinstance(value_ref, generic.IndirectObject):
        raise PriorSignatureError("signature value is not an indirect object")
    try:
        historical = reader.get_historical_resolver(revision)
        field_then = historical(field_ref.reference)
        if not isinstance(field_then, generic.DictionaryObject):
            raise PriorSignatureError("signature field missing at its signed revision")
        if _ref(field_then.raw_get("/V")) != _ref(value_ref):
            raise PriorSignatureError("the signature field value changed after signing")
        sig_then = historical(value_ref.reference)
        if not isinstance(sig_then, generic.DictionaryObject):
            raise PriorSignatureError("signature object missing at its signed revision")
        docmdp, fieldmdp = _references(sig_then)
        lock = lock_p = None
        lock_dict = field_then.get("/Lock")
        if lock_dict is not None:
            lock_dict = lock_dict.get_object()
            if "/Action" in lock_dict:
                lock = FieldMDPSpec.from_pdf_object(lock_dict)
            if "/P" in lock_dict:
                lock_p = _mdp(lock_dict["/P"])
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - unreadable /Lock or /Reference: never assumed permissive
        raise PriorSignatureError("prior signature restrictions could not be read") from None
    if kind != "certification" and docmdp is not None:
        raise PriorSignatureError("DocMDP /Reference on a signature that is not the certification")
    if kind == "certification" and docmdp is None:
        raise PriorSignatureError("certification signature without a DocMDP level")
    identity = SignatureIdentity(
        field_name=sig.field_name,
        field_ref=_ref(field_ref),
        value_ref=_ref(value_ref),
        byte_range=_byte_range(sig, size),
        signed_revision=revision,
        cms_sha256=hashlib.sha256(sig.pkcs7_content).hexdigest(),
        kind=kind,
    )
    return PriorSignature(identity, docmdp, lock_p, fieldmdp, lock)


def _perms_docmdp(root: object) -> tuple[int, int] | None:
    root = root.get_object() if isinstance(root, generic.IndirectObject) else root
    if not isinstance(root, generic.DictionaryObject):
        raise PriorSignatureError("document catalog is not a dictionary")
    perms = root.get("/Perms")
    if perms is None:
        return None
    perms = perms.get_object()
    if not isinstance(perms, generic.DictionaryObject) or "/DocMDP" not in perms:
        return None
    return _ref(perms.raw_get("/DocMDP"))


def _embedded(
    reader: PdfFileReader, size: int, exclude: str | None
) -> list[tuple[EmbeddedPdfSignature, Any]]:
    try:
        filled = [(n, ref) for n, _v, ref in enumerate_sig_fields(reader, filled_status=True) if n != exclude]
        if len(filled) > MAX_PRIOR_SIGNATURES:  # before any CMS is parsed
            raise PriorSignatureError("too many prior signatures")
        found: list[tuple[EmbeddedPdfSignature, Any]] = []
        for name, ref in filled:
            field = ref.get_object()
            if not isinstance(field, generic.DictionaryObject):
                raise PriorSignatureError("signature field is not a dictionary")
            value = field.raw_get("/V")
            if not isinstance(value, generic.IndirectObject) or not isinstance(
                value.get_object(), generic.DictionaryObject
            ):
                raise PriorSignatureError("signature value is not an indirect dictionary")
            sig = EmbeddedPdfSignature(reader, field, name)
            _byte_range(sig, size)
            found.append((sig, ref))
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - structurally broken signature dictionary or CMS
        raise PriorSignatureError("a prior signature is structurally invalid") from None
    if len({_ref(s.sig_field.raw_get("/V")) for s, _ in found}) != len(found):
        raise PriorSignatureError("two signature fields share the same signature object")
    return found


def _coverage(reader: PdfFileReader, sig: EmbeddedPdfSignature) -> None:
    try:
        value = sig.sig_field.raw_get("/V")
        if not isinstance(value, generic.IndirectObject):
            raise PriorSignatureError("signature value is not an indirect object")
        introduced = reader.xrefs.get_introducing_revision(value.reference)
        coverage = sig.evaluate_signature_coverage()
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001
        raise PriorSignatureError("a prior signature ByteRange could not be evaluated") from None
    if introduced != sig.signed_revision:
        raise PriorSignatureError("a prior signature object was redefined after signing")
    if coverage not in _COVERED:
        raise PriorSignatureError("a prior signature ByteRange does not cover a whole revision")
    sig.coverage = coverage


def _modifications(
    reader: PdfFileReader, sig: EmbeddedPdfSignature, prior: PriorSignature, ceiling: MDPPerm | None
) -> None:
    """Everything appended after ``sig`` must be classified and permitted, for its /Reference
    FieldMDP AND its /Lock, and must not exceed the DocMDP this signature imposes. Each prior
    signature judges the whole tail after it (which includes the Engine's update), so the
    restrictions are cumulative for the new change without judging an earlier change against
    a restriction that did not exist yet."""
    if sig.coverage is SignatureCoverageLevel.ENTIRE_FILE:
        return  # nothing appended after this signature
    allowed = ceiling.value if ceiling is not None else ModificationLevel.ANNOTATIONS.value
    for spec in prior.locks() or (None,):  # one review per FieldMDP in force (pyHanko takes one)
        try:
            result = DEFAULT_DIFF_POLICY.review_file(
                reader, sig.signed_revision, field_mdp_spec=spec, doc_mdp=ceiling
            )
        except Exception:  # noqa: BLE001 - diff analysis failure: never assumed permitted
            raise PriorSignatureError("changes after a prior signature could not be analysed") from None
        if isinstance(result, SuspiciousModification):
            raise PriorSignatureError("changes after a prior signature are not permitted by it")
        level = result.modification_level
        if level is ModificationLevel.OTHER or level.value > allowed:
            raise PriorSignatureError("changes after a prior signature exceed its permissions")


def _inspect(pdf: bytes, exclude: str | None) -> SignedDocument:
    reader = _reader(pdf)
    names = field_names(reader)  # limits, cycles and depth before anything else
    embedded = _embedded(reader, len(pdf), exclude)
    try:
        current_certification = _perms_docmdp(reader.root)
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001
        raise PriorSignatureError("certification (DocMDP) data could not be read") from None
    priors: list[PriorSignature] = []
    for index, (sig, field_ref) in enumerate(embedded):
        _coverage(reader, sig)
        _integrity(sig)
        value_ref = _ref(sig.sig_field.raw_get("/V"))
        try:
            certified_then = _perms_docmdp(reader.get_historical_root(sig.signed_revision)) == value_ref
        except PriorSignatureError:
            raise
        except Exception:  # noqa: BLE001
            raise PriorSignatureError("certification (DocMDP) data could not be read") from None
        if certified_then and index != 0:
            raise PriorSignatureError("/Perms /DocMDP points to a signature that is not the first")
        if certified_then and current_certification != value_ref:
            raise PriorSignatureError("/Perms /DocMDP was changed after the certification")
        if sig.sig_object_type == "/DocTimeStamp":
            kind = "document-timestamp"
        else:
            kind = "certification" if certified_then else "approval"
        priors.append(_describe(reader, sig, field_ref, kind, len(pdf)))
    if current_certification is not None and not any(p.kind == "certification" for p in priors):
        raise PriorSignatureError("/Perms /DocMDP is not associated with a certification signature")
    for (sig, _), prior in zip(embedded, priors, strict=True):
        _modifications(reader, sig, prior, prior.own_docmdp)
    return SignedDocument(tuple(priors), names)


def inspect_prior_signatures(pdf: bytes) -> SignedDocument:
    """All prior signatures intact (structure and cryptography) and the changes already made
    after each of them permitted. Raises ``PriorSignatureError``."""
    return _inspect(pdf, exclude=None)


def check_new_field(document: SignedDocument, name: str) -> None:
    """Cumulative constraints for creating and signing a NEW field named ``name``."""
    # Non-terminal names are in ``field_names`` too, so a parent of a hierarchy collides here.
    if name in document.field_names:
        raise PriorSignatureError("a form field with the new signature field name already exists")
    if document.cumulative_docmdp is MDPPerm.NO_CHANGES:
        raise PriorSignatureError("DocMDP of a prior signature forbids any change")
    for prior in document.signatures:
        if any(spec.is_locked(name) for spec in prior.locks()):
            raise PriorSignatureError("FieldMDP of a prior signature locks the new signature field")


def verify_prior_signatures(
    pdf: bytes, *, new_field_name: str, before: SignedDocument | None = None, original: bytes | None = None
) -> SignedDocument:
    """Post-condition after the Engine's incremental update (prepared or finalized PDF, or an
    artifact found by recovery). With ``before``, the prior signatures must be exactly the same
    signatures (identities: field and object references, /ByteRange, signed revision, CMS,
    kind), and the form fields the old ones plus the new one; with ``original``, the existing
    revisions must be a byte-identical prefix."""
    if original is not None and not pdf.startswith(original):
        raise PriorSignatureError("the update changed bytes of the existing revisions")
    after = _inspect(pdf, exclude=new_field_name)
    if new_field_name not in after.field_names:
        raise PriorSignatureError("the new signature field is missing")
    if before is not None:
        if after.field_names != before.field_names | {new_field_name}:
            raise PriorSignatureError("the update changed the existing form fields")
        if after.identities != before.identities:
            raise PriorSignatureError("the update changed, removed or replaced a prior signature")
    return after
