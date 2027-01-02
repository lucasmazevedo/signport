# SPDX-License-Identifier: AGPL-3.0-or-later
"""The signatures of a PDF and the PDF-level rules around them: ONE interpretation, shared by
incremental signing (E6a) and multi-signature validation (E6b).

Everything is read through pyHanko's object model (reader, historical resolvers,
``EmbeddedPdfSignature``, ``FieldMDPSpec``, diff analysis); there is no byte-level parser.

``analyse_document`` never raises for a per-signature problem: for each filled signature field
it returns ``Outcome`` values (passed / failed / indeterminate, a code and a safe reason):
- STRUCTURE: /ByteRange of four integers ``[0, a, b, c]`` with ``0 < a < b``, ``c > 0`` and
  ``b + c <= len(pdf)`` (ordered, non-overlapping, inside the file); pyHanko coverage
  ``ENTIRE_FILE``/``ENTIRE_REVISION`` (gap = exactly the hex /Contents, revision covered) and
  no uncovered bytes after the last revision; the signature object is not redefined after the
  revision that introduced it; the field showed this same object when it was signed; no two
  fields share one signature object; a certification is the first signature;
- INTEGRITY (cryptographic, not trust): CMS signature over the signed attributes and
  ``messageDigest`` = ByteRange digest; for /DocTimeStamp, the token's signature and its
  ``messageImprint`` = ByteRange digest. A valid timestamp token proves integrity only, never
  temporal trust;
- RESTRICTIONS read from the revision the signature protects, never from a later definition:
  /Reference DocMDP and FieldMDP (one of each at most; ``/UR``/``/UR3`` ignored; anything else
  refused), the field's /Lock (/Action + /Fields, /P), and whether /Perms /DocMDP pointed to it;
  the current /Perms /DocMDP must still point to that certification;
- MODIFICATIONS after the signature: pyHanko's diff analysis, generic and then once per FieldMDP
  in force (/Reference and /Lock), judged against the signature's OWN DocMDP. Each signature
  judges the whole tail after its revision, so restrictions are cumulative for later changes
  without being applied retroactively to earlier ones.
It also lists the signatures that existed in an earlier revision and are no longer reachable
(removed, emptied or hidden).

Only document-level problems raise ``PriorSignatureError`` there (malformed PDF or form tree,
limits). E6a (``inspect_prior_signatures``/``verify_prior_signatures``) refuses on the first
non-passed outcome; E6b maps the same outcomes to report checks.

Fail-closed, not omniscient: unknown, suspicious or unanalysable changes are never permitted,
but the diff analysis is pyHanko's heuristic and cannot guarantee that every possible PDF
manipulation is detected.
"""

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.diff_analysis import ModificationLevel, SuspiciousModification
from pyhanko.sign.fields import FieldMDPSpec, MDPPerm, SigSeedSubFilter, enumerate_sig_fields
from pyhanko.sign.validation.generic_cms import validate_sig_integrity
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko.sign.validation.status import SignatureCoverageLevel

from signport_engine.pdf.metadata import DIFF_POLICY

MAX_PRIOR_SIGNATURES = 20
MAX_REVISIONS = 64
# E9: announced as Capabilities.limits.max_pdf_pages; the ACTUAL pages of the page tree (bounded
# traversal, E9-REV-05), checked before any further processing, for preparation and validation.
MAX_PDF_PAGES = 1000
# E9-REV-05: the page tree is walked, never trusted: at most this many nodes (pages and
# intermediate nodes) and this depth, so a hostile tree cannot exhaust the traversal itself.
MAX_PAGE_TREE_NODES = 2 * MAX_PDF_PAGES + 64
MAX_PAGE_TREE_DEPTH = 64
MAX_FIELDS = 10_000
MAX_FIELD_DEPTH = 32
_COVERED = (SignatureCoverageLevel.ENTIRE_FILE, SignatureCoverageLevel.ENTIRE_REVISION)
_USAGE_RIGHTS = ("/UR", "/UR3")
_SUBFILTERS = frozenset(s.value for s in SigSeedSubFilter)  # what pyHanko validates

# Report codes (mapped to P0 Check.code by the validation layer).
BYTE_RANGE_INVALID = "BYTE_RANGE_INVALID"
COVERAGE_INCOMPLETE = "COVERAGE_INCOMPLETE"
SIGNATURE_STRUCTURE_INVALID = "SIGNATURE_STRUCTURE_INVALID"
DIGEST_MISMATCH = "DIGEST_MISMATCH"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
INTEGRITY_NOT_VERIFIED = "INTEGRITY_NOT_VERIFIED"
MODIFICATION_NOT_PERMITTED = "MODIFICATION_NOT_PERMITTED"
DOCMDP_VIOLATION = "DOCMDP_VIOLATION"
FIELDMDP_VIOLATION = "FIELDMDP_VIOLATION"
MODIFICATION_UNCLASSIFIED = "MODIFICATION_UNCLASSIFIED"
SIGNATURE_REMOVED = "SIGNATURE_REMOVED"
NOT_EVALUATED = "NOT_EVALUATED"  # the check was not executed (never reported as passed)

PASSED, FAILED, INDETERMINATE = "passed", "failed", "indeterminate"

__all__ = [
    "DocumentAnalysis",
    "Outcome",
    "PriorSignature",
    "PriorSignatureError",
    "RemovedSignature",
    "SignatureAnalysis",
    "SignatureIdentity",
    "SignedDocument",
    "analyse_document",
    "check_new_field",
    "field_names",
    "inspect_prior_signatures",
    "integrity_outcome",
    "verify_prior_signatures",
]


class PriorSignatureError(Exception):
    """A signature, or the change the Engine would make, is not acceptable. The message is safe
    to return to the caller (no document content)."""

    def __init__(self, message: str, code: str = SIGNATURE_STRUCTURE_INVALID, status: str = FAILED) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.limit = message.startswith("too many")


@dataclass(frozen=True, slots=True)
class Outcome:
    status: str  # passed | failed | indeterminate
    code: str | None = None
    reason: str = ""

    @property
    def passed(self) -> bool:
        return self.status == PASSED

    @classmethod
    def of(cls, exc: PriorSignatureError) -> "Outcome":
        return cls(exc.status, exc.code, str(exc))


OK = Outcome(PASSED)
# E6-REV-01: a dimension that was not executed is indeterminate, never ``OK``.
UNEVALUATED = Outcome(INDETERMINATE, NOT_EVALUATED, "not evaluated: the signature structure was rejected")


@dataclass(frozen=True, slots=True)
class SignatureIdentity:
    """What makes a signature THE same signature (E6-R02)."""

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
class SignatureAnalysis:
    field_name: str
    value_ref: tuple[int, int]  # the signature object: identity, never the name alone (E6b-R02)
    embedded: EmbeddedPdfSignature = field(repr=False, compare=False)
    structure: Outcome
    integrity: Outcome
    restrictions: Outcome  # history, /Reference, /Lock, /Perms association
    modifications: Outcome  # diff analysis of everything after the signature
    prior: PriorSignature | None

    @property
    def recognized(self) -> bool:
        """Whether pyHanko's validator handles it (its own enumeration skips the others)."""
        return str(self.embedded.sig_object.get("/SubFilter")) in _SUBFILTERS

    @property
    def is_timestamp(self) -> bool:
        return self.embedded.sig_object_type == "/DocTimeStamp"

    @property
    def modifications_check(self) -> Outcome:
        """What the report's ``modifications`` dimension shows."""
        return self.restrictions if not self.restrictions.passed else self.modifications


@dataclass(frozen=True, slots=True)
class RemovedSignature:
    """A signature that existed in an earlier revision and is no longer reachable."""

    field_name: str
    value_ref: tuple[int, int]
    last_revision: int
    embedded: EmbeddedPdfSignature | None = field(repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class DocumentAnalysis:
    signatures: tuple[SignatureAnalysis, ...]
    removed: tuple[RemovedSignature, ...]
    field_names: frozenset[str]
    document: Outcome  # document-level association problems (e.g. /Perms /DocMDP)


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


# ------------------------------------------------------------------ reading


def _reader(pdf: bytes) -> PdfFileReader:
    try:
        reader = PdfFileReader(BytesIO(pdf), strict=True)
        if reader.encrypted:
            raise PriorSignatureError("encrypted PDFs are not supported")
        if reader.xrefs.total_revisions > MAX_REVISIONS:
            raise PriorSignatureError("too many revisions")
        if reader.xrefs.hybrid_xrefs_present:
            raise PriorSignatureError("hybrid cross-reference documents are not supported")
        _count_pages(reader)
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - any parse failure of untrusted input
        raise PriorSignatureError("PDF is malformed") from None
    return reader


def _count_pages(reader: PdfFileReader) -> int:
    """E9-REV-05: the page count is NOT trusted from ``/Pages /Count``. The tree is walked with
    hard bounds (nodes, depth; a node visited twice is a cycle or a shared subtree) and stops as
    soon as the leaves exceed ``MAX_PDF_PAGES``; the declared count must equal the actual one."""
    root: Any = reader.root.raw_get("/Pages")
    top = root.get_object() if isinstance(root, generic.IndirectObject) else root
    if not isinstance(top, generic.DictionaryObject):
        raise PriorSignatureError("PDF is malformed")
    declared = top.get("/Count")
    if not isinstance(declared, int) or isinstance(declared, bool) or declared < 0:
        raise PriorSignatureError("PDF is malformed")
    if declared > MAX_PDF_PAGES:
        raise PriorSignatureError("too many pages")
    seen: set[tuple[int, int]] = set()
    stack: list[tuple[Any, int]] = [(root, 0)]
    leaves = nodes = 0
    while stack:
        ref, depth = stack.pop()
        nodes += 1
        if nodes > MAX_PAGE_TREE_NODES or depth > MAX_PAGE_TREE_DEPTH:
            raise PriorSignatureError("too many page tree nodes")
        if isinstance(ref, generic.IndirectObject):
            ident = (ref.idnum, ref.generation)
            if ident in seen:
                raise PriorSignatureError("PDF is malformed")  # cycle or shared page subtree
            seen.add(ident)
        node = ref.get_object() if isinstance(ref, generic.IndirectObject) else ref
        if not isinstance(node, generic.DictionaryObject):
            raise PriorSignatureError("PDF is malformed")
        kind = node.get("/Type")
        if kind == "/Pages":
            kids = node.raw_get("/Kids") if "/Kids" in node else None
            kids = kids.get_object() if isinstance(kids, generic.IndirectObject) else kids
            if not isinstance(kids, generic.ArrayObject):
                raise PriorSignatureError("PDF is malformed")
            stack.extend((kid, depth + 1) for kid in kids)
        elif kind == "/Page":
            leaves += 1
            if leaves > MAX_PDF_PAGES:
                raise PriorSignatureError("too many pages")
        else:
            raise PriorSignatureError("PDF is malformed")
    if leaves != declared:
        raise PriorSignatureError("PDF is malformed")  # the declared count lies
    return leaves


def field_names(reader: PdfFileReader) -> frozenset[str]:
    """Every fully qualified field name of the CURRENT /AcroForm (see ``_walk_fields``)."""
    return _walk_fields(reader.root)


def _walk_fields(root: object) -> frozenset[str]:
    """Every fully qualified field name in /AcroForm (terminal and non-terminal) of one revision's
    catalog, with limits on the number of fields and the depth, and refusal of cycles, duplicated
    references and malformed entries (a /Fields or /Kids entry that is not an indirect reference
    to a dictionary): pyHanko would skip some of them when reading and assert on them when
    writing (E6-R06). Applied to EVERY revision before any signature is parsed (E6-REV-03)."""
    names: set[str] = set()
    try:
        root = root.get_object() if isinstance(root, generic.IndirectObject) else root
        if not isinstance(root, generic.DictionaryObject):
            raise PriorSignatureError("document catalog is not a dictionary")
        acroform = root.get("/AcroForm")
        if acroform is None:
            return frozenset()
        acroform = acroform.get_object()
        if not isinstance(acroform, generic.DictionaryObject):
            raise PriorSignatureError("malformed /AcroForm")
        roots = acroform.get("/Fields")
        if roots is None:
            return frozenset()
    except PriorSignatureError:
        raise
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
    """A PDF integer 1, 2 or 3, nothing else: a real (2.0), a string ("2"), a boolean or a name
    is refused, never converted (E6-REV-04)."""
    if isinstance(value, int) and not isinstance(value, bool) and value in (1, 2, 3):
        return MDPPerm(int(value))
    raise _unreadable("invalid or unknown DocMDP permission level")


def _fieldmdp(params: object) -> FieldMDPSpec:
    """A FieldMDP dictionary (/Reference TransformParams or /Lock), strictly: /Action is a known
    name and, unless /All, /Fields is an array of text strings. pyHanko's reader would keep
    any /Fields value and fail (or match nothing) later (E6-REV-04)."""
    if not isinstance(params, generic.DictionaryObject):
        raise _unreadable("FieldMDP parameters are not a dictionary")
    action = params.get("/Action")
    if not isinstance(action, generic.NameObject) or action not in ("/All", "/Include", "/Exclude"):
        raise _unreadable("invalid or unknown FieldMDP /Action")
    if action != "/All":
        names = params.get("/Fields")
        if not isinstance(names, generic.ArrayObject) or not all(isinstance(n, str) for n in names):
            raise _unreadable("invalid or unknown FieldMDP /Fields")
    return FieldMDPSpec.from_pdf_object(params)


def _ref(obj: object) -> tuple[int, int]:
    if not isinstance(obj, generic.IndirectObject):
        raise PriorSignatureError("expected an indirect reference")
    return obj.idnum, obj.generation


def _value(sig: EmbeddedPdfSignature) -> generic.IndirectObject:
    value = sig.sig_field.raw_get("/V")
    if not isinstance(value, generic.IndirectObject):
        raise PriorSignatureError("signature value is not an indirect object")
    return value


def _byte_range(sig: EmbeddedPdfSignature, size: int) -> tuple[int, int, int, int]:
    """Ordered, non-overlapping, inside the file (E4 rules); the gap/coverage are pyHanko's."""
    raw = sig.byte_range
    if not isinstance(raw, generic.ArrayObject) or len(raw) != 4:
        raise PriorSignatureError("a prior signature ByteRange is not four integers", BYTE_RANGE_INVALID)
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in raw):
        raise PriorSignatureError("a prior signature ByteRange is not four integers", BYTE_RANGE_INVALID)
    start, first, second, length = (int(v) for v in raw)
    if start != 0 or first <= 0 or second <= first or length <= 0 or second + length > size:
        raise PriorSignatureError(
            "a prior signature ByteRange is out of order or out of bounds", BYTE_RANGE_INVALID
        )
    return start, first, second, length


def _coverage(reader: PdfFileReader, sig: EmbeddedPdfSignature) -> None:
    try:
        introduced = reader.xrefs.get_introducing_revision(_value(sig).reference)
        coverage = sig.evaluate_signature_coverage()
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001
        raise PriorSignatureError("a prior signature ByteRange could not be evaluated") from None
    if introduced != sig.signed_revision:
        raise PriorSignatureError("a prior signature object was redefined after signing")
    if coverage not in _COVERED:
        raise PriorSignatureError(
            "a prior signature ByteRange does not cover a whole revision", COVERAGE_INCOMPLETE
        )
    if (
        coverage is SignatureCoverageLevel.ENTIRE_REVISION
        and sig.signed_revision == reader.xrefs.total_revisions - 1
    ):  # the file goes on after the last revision with bytes that are not a revision
        raise PriorSignatureError("bytes after the last revision are not covered", COVERAGE_INCOMPLETE)
    sig.coverage = coverage


def _integrity(sig: EmbeddedPdfSignature) -> None:
    """CMS signature and messageDigest bound to the ByteRange digest; no trust involved."""
    try:
        signer_cert = sig.signer_cert
    except Exception:  # noqa: BLE001 - CMS without a usable signer certificate
        raise PriorSignatureError(
            "prior signature integrity cannot be verified (no signer certificate)",
            INTEGRITY_NOT_VERIFIED,
            INDETERMINATE,
        ) from None
    try:
        encap: Any = sig.signed_data["encap_content_info"]
        content_type = encap["content_type"].native
        if sig.sig_object_type == "/DocTimeStamp":
            if content_type != "tst_info":
                raise PriorSignatureError(
                    "document timestamp does not carry a timestamp token", SIGNATURE_INVALID
                )
            econtent = encap["content"]
            digest = hashlib.new(sig.md_algorithm, econtent.contents).digest()
            intact, valid = validate_sig_integrity(sig.signer_info, signer_cert, "tst_info", digest)
            imprint = econtent.parsed["message_imprint"]["hashed_message"].native
            intact = intact and imprint == sig.compute_digest()
        else:
            if content_type != "data" or encap["content"].native is not None:
                raise PriorSignatureError(
                    "prior signature is not a detached CMS over id-data", SIGNATURE_INVALID
                )
            intact, valid = validate_sig_integrity(sig.signer_info, signer_cert, "data", sig.compute_digest())
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - malformed CMS, unsupported or weak algorithm
        raise PriorSignatureError(
            "prior signature integrity cannot be verified", INTEGRITY_NOT_VERIFIED, INDETERMINATE
        ) from None
    if not intact:
        raise PriorSignatureError(
            "prior signature does not match the signed bytes (tampered)", DIGEST_MISMATCH
        )
    if not valid:
        raise PriorSignatureError("prior signature value is invalid", SIGNATURE_INVALID)


def _unreadable(message: str) -> PriorSignatureError:
    return PriorSignatureError(message, MODIFICATION_UNCLASSIFIED, INDETERMINATE)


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
        raise _unreadable("signature /Reference is not an array")
    for entry in refs:
        entry = entry.get_object()
        if not isinstance(entry, generic.DictionaryObject):
            raise _unreadable("signature /Reference entry is not a dictionary")
        method = str(entry.get("/TransformMethod"))
        if method in _USAGE_RIGHTS:
            continue
        if method in seen or method not in ("/DocMDP", "/FieldMDP"):
            raise _unreadable("ambiguous or unknown signature /Reference")
        seen.add(method)
        params = entry.get("/TransformParams")
        params = params.get_object() if params is not None else generic.DictionaryObject()
        if not isinstance(params, generic.DictionaryObject):
            raise _unreadable("signature /TransformParams is not a dictionary")
        if method == "/DocMDP":
            docmdp = _mdp(params.get("/P", 2))  # /P defaults to 2 (ISO 32000-1, Table 254)
        else:
            fieldmdp = _fieldmdp(params)
    return docmdp, fieldmdp


def _describe(
    reader: PdfFileReader, sig: EmbeddedPdfSignature, field_ref: generic.IndirectObject, kind: str, size: int
) -> PriorSignature:
    """Restrictions as defined in the revision this signature protects (E6-R01)."""
    revision = sig.signed_revision
    value_ref = _value(sig)
    try:
        historical = reader.get_historical_resolver(revision)
        try:  # a field created after the signature does not exist at its revision (E6-REV-02)
            field_then = historical(field_ref.reference)
        except Exception:  # noqa: BLE001
            field_then = None
        if not isinstance(field_then, generic.DictionaryObject):
            raise PriorSignatureError("signature field missing at its signed revision")
        value_then = field_then.raw_get("/V") if "/V" in field_then else None
        if value_then is None or _ref(value_then) != _ref(value_ref):
            raise PriorSignatureError("the signature field value changed after signing")
        sig_then = historical(value_ref.reference)
        if not isinstance(sig_then, generic.DictionaryObject):
            raise PriorSignatureError("signature object missing at its signed revision")
        docmdp, fieldmdp = _references(sig_then)
        lock = lock_p = None
        lock_dict = field_then.get("/Lock")
        if lock_dict is not None:  # present: a dictionary with /Action (ISO 32000, Table 233)
            lock_dict = lock_dict.get_object()
            if not isinstance(lock_dict, generic.DictionaryObject) or "/Action" not in lock_dict:
                raise _unreadable("signature field /Lock could not be read (malformed)")
            lock = _fieldmdp(lock_dict)
            if "/P" in lock_dict:
                lock_p = _mdp(lock_dict["/P"])
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - unreadable /Lock or /Reference: never assumed permissive
        raise _unreadable("prior signature restrictions could not be read") from None
    if kind != "certification" and docmdp is not None:
        raise _unreadable("DocMDP /Reference on a signature that is not the certification")
    if kind == "certification" and docmdp is None:
        raise _unreadable("certification signature without a DocMDP level")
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
    if not isinstance(perms, generic.DictionaryObject):  # malformed, not "no DocMDP" (E6-REV-04)
        raise _unreadable("/Perms is not a dictionary")
    if "/DocMDP" not in perms:
        return None
    docmdp = perms.raw_get("/DocMDP")
    if not isinstance(docmdp, generic.IndirectObject):
        raise _unreadable("/Perms /DocMDP is not a reference to a signature")
    return _ref(docmdp)


def _modifications(
    reader: PdfFileReader, sig: EmbeddedPdfSignature, prior: PriorSignature, ceiling: MDPPerm | None
) -> None:
    """Everything appended after ``sig`` must be classified and permitted: first the generic
    review, then once per FieldMDP in force (/Reference and /Lock), never exceeding the DocMDP
    this signature imposes. Each prior signature judges the whole tail after it, so the
    restrictions are cumulative for later changes without judging an earlier change against a
    restriction that did not exist yet. pyHanko's SuspiciousModification means the change is
    outside every category its policy permits (pyHanko itself treats it like OTHER)."""
    if sig.coverage is SignatureCoverageLevel.ENTIRE_FILE:
        return  # nothing appended after this signature
    allowed = ceiling.value if ceiling is not None else ModificationLevel.ANNOTATIONS.value
    for spec in (None, *prior.locks()):
        try:
            result = DIFF_POLICY.review_file(
                reader, sig.signed_revision, field_mdp_spec=spec, doc_mdp=ceiling
            )
        except Exception:  # noqa: BLE001 - diff analysis failure: never assumed permitted
            raise PriorSignatureError(
                "changes after a prior signature could not be analysed",
                MODIFICATION_UNCLASSIFIED,
                INDETERMINATE,
            ) from None
        if isinstance(result, SuspiciousModification):
            code = MODIFICATION_NOT_PERMITTED if spec is None else FIELDMDP_VIOLATION
            raise PriorSignatureError("changes after a prior signature are not permitted by it", code)
        level = result.modification_level
        if level is ModificationLevel.OTHER:
            raise PriorSignatureError(
                "changes after a prior signature exceed its permissions", MODIFICATION_NOT_PERMITTED
            )
        if level.value > allowed:
            raise PriorSignatureError(
                "changes after a prior signature exceed its permissions", DOCMDP_VIOLATION
            )


def _embedded(reader: PdfFileReader, exclude: str | None) -> list[tuple[EmbeddedPdfSignature, Any]]:
    try:
        filled = [(n, ref) for n, _v, ref in enumerate_sig_fields(reader, filled_status=True) if n != exclude]
        if len(filled) > MAX_PRIOR_SIGNATURES:  # before any CMS is parsed
            raise PriorSignatureError("too many prior signatures")
        found: list[tuple[EmbeddedPdfSignature, Any]] = []
        for name, ref in filled:
            node = ref.get_object()
            if not isinstance(node, generic.DictionaryObject):
                raise PriorSignatureError("signature field is not a dictionary")
            value = node.raw_get("/V")
            if not isinstance(value, generic.IndirectObject) or not isinstance(
                value.get_object(), generic.DictionaryObject
            ):
                raise PriorSignatureError("signature value is not an indirect dictionary")
            found.append((EmbeddedPdfSignature(reader, node, name), ref))
    except PriorSignatureError:
        raise
    except Exception:  # noqa: BLE001 - structurally broken signature dictionary or CMS
        raise PriorSignatureError("a prior signature is structurally invalid") from None
    # Revision order, not /Fields order (E6b-R01): "first" and "last" mean signed first and last.
    return sorted(found, key=lambda item: item[0].signed_revision)


def _history(
    reader: PdfFileReader, exclude: str | None
) -> tuple[frozenset[str], dict[tuple[int, int], tuple[str, int, Any]]]:
    """Every revision's form tree under the same limits as the current one (fields, depth,
    cycles, duplicated references, malformed entries), and every signature object filled in any
    revision, keyed by its object reference (E6-REV-03). The number of DISTINCT signatures over
    the whole history (removed ones included) is limited before any CMS is parsed. Returns the
    current field names and, per signature object, the last revision that showed it."""
    last_seen: dict[tuple[int, int], tuple[str, int, Any]] = {}
    current: frozenset[str] = frozenset()
    total = reader.xrefs.total_revisions
    for revision in range(total):
        try:
            historical = reader.get_historical_resolver(revision)
            root = historical.root
        except Exception:  # noqa: BLE001
            raise PriorSignatureError("earlier revisions could not be read") from None
        names = _walk_fields(root)  # limits and cycles BEFORE pyHanko walks the tree
        if revision == total - 1:
            current = names
        if not names:
            continue
        try:
            for name, _v, ref in enumerate_sig_fields(historical, filled_status=True):
                if name == exclude:
                    continue
                node = ref.get_object()
                if not isinstance(node, generic.DictionaryObject):
                    raise PriorSignatureError("signature field is not a dictionary")
                last_seen[_ref(node.raw_get("/V"))] = (name, revision, node)
        except PriorSignatureError:
            raise
        except Exception:  # noqa: BLE001
            raise PriorSignatureError("earlier revisions' signature fields could not be read") from None
        if len(last_seen) > MAX_PRIOR_SIGNATURES:
            raise PriorSignatureError("too many prior signatures")
    return current, last_seen


def _removed(
    reader: PdfFileReader,
    last_seen: dict[tuple[int, int], tuple[str, int, Any]],
    current: set[tuple[int, int]],
) -> tuple[RemovedSignature, ...]:
    """Signatures filled in some earlier revision whose signature object is no longer reachable
    from any current signature field (removed, emptied or hidden). A signature that disappears
    only in an intermediate revision and comes back is current: the changes after it (its
    removal and reinsertion) are judged by its diff analysis."""
    removed: list[RemovedSignature] = []
    for value_ref, (name, revision, node) in sorted(last_seen.items(), key=lambda kv: kv[1][1]):
        if value_ref in current:
            continue
        try:
            embedded: EmbeddedPdfSignature | None = EmbeddedPdfSignature(reader, node, name)
        except Exception:  # noqa: BLE001 - reported as removed even if its CMS is unreadable
            embedded = None
        removed.append(RemovedSignature(name, value_ref, revision, embedded))
    return tuple(removed)


def integrity_outcome(sig: EmbeddedPdfSignature) -> Outcome:
    """Cryptographic integrity of one signature as an outcome (never raises)."""
    try:
        _integrity(sig)
    except PriorSignatureError as exc:
        return Outcome.of(exc)
    return OK


# ------------------------------------------------------------------ the single analysis


def analyse_document(pdf: bytes, *, exclude: str | None = None) -> DocumentAnalysis:
    """Per-signature outcomes (never raises for them); raises ``PriorSignatureError`` only for
    document-level problems: malformed PDF or form tree, limits, unreadable signatures."""
    reader = _reader(pdf)
    # Limits, cycles and depth of EVERY revision, and the number of distinct signatures over the
    # whole history, before any CMS is parsed (E6-REV-03).
    names, last_seen = _history(reader, exclude)
    embedded = _embedded(reader, exclude)
    try:
        current_certification = _perms_docmdp(reader.root)
    except Exception:  # noqa: BLE001
        raise PriorSignatureError("certification (DocMDP) data could not be read") from None
    value_refs = [_ref(sig.sig_field.raw_get("/V")) for sig, _ in embedded]
    analyses: list[SignatureAnalysis] = []
    for index, (sig, field_ref) in enumerate(embedded):
        # Only the structure is always evaluated; the other dimensions are UNEVALUATED until their
        # check actually runs (E6-REV-01): a skipped check is never reported as passed.
        structure = OK
        integrity = restrictions = modifications = UNEVALUATED
        prior: PriorSignature | None = None
        try:
            _byte_range(sig, len(pdf))
            if value_refs.count(value_refs[index]) > 1:
                raise PriorSignatureError("two signature fields share the same signature object")
            _coverage(reader, sig)
        except PriorSignatureError as exc:
            structure = Outcome.of(exc)
        if structure.passed:
            integrity = integrity_outcome(sig)
            if str(sig.sig_object.get("/SubFilter")) not in _SUBFILTERS:  # see ``recognized``
                # pyHanko's own enumeration would silently skip it: never accepted, never dropped
                structure = Outcome(FAILED, SIGNATURE_STRUCTURE_INVALID, "unsupported signature /SubFilter")
            try:
                certified_then = (
                    _perms_docmdp(reader.get_historical_root(sig.signed_revision)) == value_refs[index]
                )
                if certified_then and index != 0:
                    raise PriorSignatureError("/Perms /DocMDP points to a signature that is not the first")
                if certified_then and current_certification != value_refs[index]:
                    raise PriorSignatureError(
                        "/Perms /DocMDP was changed after the certification", MODIFICATION_NOT_PERMITTED
                    )
                if sig.sig_object_type == "/DocTimeStamp":
                    kind = "document-timestamp"
                else:
                    kind = "certification" if certified_then else "approval"
                prior = _describe(reader, sig, field_ref, kind, len(pdf))
                restrictions = OK
            except PriorSignatureError as exc:
                if exc.code == SIGNATURE_STRUCTURE_INVALID:
                    structure = Outcome.of(exc)
                else:
                    restrictions = Outcome.of(exc)
            except Exception:  # noqa: BLE001
                restrictions = Outcome.of(_unreadable("certification (DocMDP) data could not be read"))
        if structure.passed and prior is None and restrictions is UNEVALUATED:
            restrictions = Outcome.of(_unreadable("prior signature restrictions could not be read"))
        if prior is not None and structure.passed:
            modifications = OK
            try:
                _modifications(reader, sig, prior, prior.own_docmdp)
            except PriorSignatureError as exc:
                modifications = Outcome.of(exc)
        analyses.append(
            SignatureAnalysis(
                sig.field_name,
                value_refs[index],
                sig,
                structure,
                integrity,
                restrictions,
                modifications,
                prior,
            )
        )
    document = OK
    if (
        current_certification is not None
        and not any(a.prior is not None and a.prior.kind == "certification" for a in analyses)
        and all(a.structure.passed for a in analyses)
    ):
        document = Outcome(
            FAILED,
            MODIFICATION_NOT_PERMITTED,
            "/Perms /DocMDP is not associated with a certification signature",
        )
    removed = _removed(reader, last_seen, set(value_refs))
    return DocumentAnalysis(tuple(analyses), removed, names, document)


# ------------------------------------------------------------------ E6a: refusing consumers


def _refuse(outcome: Outcome) -> None:
    if not outcome.passed:
        raise PriorSignatureError(outcome.reason, outcome.code or SIGNATURE_STRUCTURE_INVALID, outcome.status)


def _inspect(pdf: bytes, exclude: str | None) -> SignedDocument:
    analysis = analyse_document(pdf, exclude=exclude)
    for a in analysis.signatures:  # structure, integrity, restrictions first (in document order)
        _refuse(a.structure)
        _refuse(a.integrity)
        _refuse(a.restrictions)
    _refuse(analysis.document)
    if analysis.removed:
        raise PriorSignatureError(
            "a prior signature was removed or hidden in a later revision", SIGNATURE_REMOVED
        )
    for a in analysis.signatures:  # then the changes made after each of them
        _refuse(a.modifications)
    priors = tuple(a.prior for a in analysis.signatures if a.prior is not None)
    return SignedDocument(priors, analysis.field_names)


def inspect_prior_signatures(pdf: bytes) -> SignedDocument:
    """All prior signatures intact (structure and cryptography), none removed or hidden, and the
    changes already made after each of them permitted. Raises ``PriorSignatureError``."""
    return _inspect(pdf, exclude=None)


def check_new_field(document: SignedDocument, name: str) -> None:
    """Cumulative constraints for creating and signing a NEW field named ``name``."""
    # Non-terminal names are in ``field_names`` too, so a parent of a hierarchy collides here.
    if name in document.field_names:
        raise PriorSignatureError("a form field with the new signature field name already exists")
    # MAX_PRIOR_SIGNATURES bounds the signatures of a DOCUMENT (removed ones included). The
    # Engine never produces a document it would itself refuse: a document that already has the
    # maximum cannot receive another signature (E6-REV-03).
    if len(document.signatures) >= MAX_PRIOR_SIGNATURES:
        raise PriorSignatureError("too many signatures to add another one")
    if document.cumulative_docmdp is MDPPerm.NO_CHANGES:
        raise PriorSignatureError("DocMDP of a prior signature forbids any change", DOCMDP_VIOLATION)
    for prior in document.signatures:
        if any(spec.is_locked(name) for spec in prior.locks()):
            raise PriorSignatureError(
                "FieldMDP of a prior signature locks the new signature field", FIELDMDP_VIOLATION
            )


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
