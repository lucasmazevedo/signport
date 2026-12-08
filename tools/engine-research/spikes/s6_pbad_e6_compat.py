# Spike S6 (E7a review C01, disposable): how do /PBAD.PAdES signatures interact with the shared
# E6 analysis, incremental preparation, finalization binding and validation? Synthetic only.
# Uses the real Engine functions on main (3b72bcb); nothing in the repository is modified.
import asyncio
import datetime as dt
import hashlib
import sys
import tempfile
from io import BytesIO
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[3] / "apps" / "engine"
sys.path.insert(0, str(ENGINE))
sys.path.insert(0, str(ENGINE / "tests"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from asn1crypto import algos  # noqa: E402
from asn1crypto import x509 as asn1_x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, utils  # noqa: E402
from pyhanko.pdf_utils import generic  # noqa: E402
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter  # noqa: E402
from pyhanko.pdf_utils.reader import PdfFileReader  # noqa: E402
from pyhanko.sign import fields  # noqa: E402
from pyhanko.sign.ades.api import CAdESSignedAttrSpec  # noqa: E402
from pyhanko.sign.fields import MDPPerm  # noqa: E402
from pyhanko.sign.signers import cms_embedder  # noqa: E402
from pyhanko.sign.signers.pdf_byterange import SignatureObject  # noqa: E402
from pyhanko.sign.signers.pdf_cms import ExternalSigner, PdfCMSSignedAttributes  # noqa: E402
from pyhanko_certvalidator.registry import SimpleCertificateStore  # noqa: E402

from s3_adrb_generation import POLICY_OID, internal_policy_hash, policy_attr, PA_FILE  # noqa: E402
from signport_engine.errors import StateIntegrityError  # noqa: E402
from signport_engine.pdf import prior_signatures as pdfsig  # noqa: E402
from signport_engine.pdf.external_signing import complete_external_signature, prepare_external_signature, sha256_hex  # noqa: E402
from signport_engine.pdf.signature_field import bind_signature_field  # noqa: E402
from signport_engine.validation.policy import SYNTHETIC_PROFILE, RevocationEvidence  # noqa: E402
from signport_engine.validation.signatures import assess_pdf_signatures  # noqa: E402
from support.pdfs import synthetic_pdf  # noqa: E402
from support.pki import build_lab_pki  # noqa: E402
from support.revocation import crl, trust_store  # noqa: E402
from support.signed_pdfs import pyhanko_sign  # noqa: E402

PKI = build_lab_pki()
HASH, _ = internal_policy_hash(PA_FILE.read_bytes())


async def pbad_sign(pdf: bytes, field: str, *, filter_pbad: bool = True) -> bytes:
    signer = PKI.signer
    cert = asn1_x509.Certificate.load(signer.der)
    ext = ExternalSigner(cert, SimpleCertificateStore.from_certs([cert, asn1_x509.Certificate.load(PKI.intermediate.der)]), 256, algos.SignedDigestAlgorithm({"algorithm": "sha256_rsa"}))
    w = IncrementalPdfFileWriter(BytesIO(pdf), strict=True)
    cw = cms_embedder.PdfCMSEmbedder().write_cms(field_name=field, writer=w)
    next(cw)
    so = SignatureObject(timestamp=dt.datetime.now(dt.UTC), subfilter=fields.SigSeedSubFilter.PBAD_PADES, bytes_reserved=16384)
    if filter_pbad:
        so[generic.pdf_name("/Filter")] = generic.pdf_name("/PBAD_PAdES")
    cw.send(cms_embedder.SigObjSetup(sig_placeholder=so))
    prep, out = cw.send(cms_embedder.SigIOSetup(md_algorithm="sha256", in_place=False))
    attrs = await ext.signed_attrs(prep.document_digest, "sha256", attr_settings=PdfCMSSignedAttributes(cades_signed_attrs=CAdESSignedAttrSpec(signature_policy_identifier=policy_attr(POLICY_OID, HASH))), use_pades=True)
    ext._signature_value = signer.key.sign(hashlib.sha256(attrs.dump()).digest(), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    cw.send(await ext.async_sign_prescribed_attributes("sha256", signed_attrs=attrs))
    out.seek(0)
    return out.read()


async def engine_sign(pdf: bytes, field: str) -> bytes:
    prepared = await prepare_external_signature(pdf, expected_document_sha256=sha256_hex(pdf), certificate_der=PKI.signer.der, chain_der=PKI.chain_der, field_name=field)
    raw = PKI.signer.key.sign(prepared.signed_attributes_digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    return await complete_external_signature(prepared, signature=raw, signature_algorithm="RSA_PKCS1_V1_5", certificate_sha256=prepared.certificate_sha256)


def analysis(pdf: bytes, label: str) -> None:
    a = pdfsig.analyse_document(pdf)
    for s in a.signatures:
        print(f"   [{label}] {s.field_name}: recognized={s.recognized} structure={s.structure.status} integrity={s.integrity.status} restrictions={s.restrictions.status} modifications={s.modifications.status} subfilter={s.embedded.sig_object.get('/SubFilter')} filter={s.embedded.sig_object.get('/Filter')}")


async def assess(pdf: bytes, label: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        ts = trust_store(Path(tmp), [PKI.root])
        ev = RevocationEvidence(crls=(crl(PKI.root), crl(PKI.intermediate)))
        res = await assess_pdf_signatures(pdf, trust=ts, profile=SYNTHETIC_PROFILE, evidence=ev, moment=dt.datetime.now(dt.UTC))
        for r in res:
            print(f"   [{label}] assess {r.field_name}: decision={r.decision} policy={r.checks['policy'].status if 'policy' in r.checks else '-'} " + " ".join(f"{k}={v.status}" for k, v in r.checks.items() if k != 'policy'))


def binding(pdf: bytes, field: str) -> str:
    r = PdfFileReader(BytesIO(pdf))
    sig = [e for e in r.embedded_signatures if e.field_name == field][0]
    br = [int(x) for x in sig.sig_object["/ByteRange"]]
    try:
        bind_signature_field(pdf, field, start=br[1], end=br[2])
        return "bound"
    except StateIntegrityError as exc:
        return f"StateIntegrityError: {exc}"


def structure(pdf: bytes, field: str) -> dict[str, list[str]]:
    r = PdfFileReader(BytesIO(pdf))
    af = r.root["/AcroForm"]
    out = {"AcroForm": sorted(af.keys())}
    for f in af["/Fields"]:
        fo = f.get_object()
        if fo.get("/T") == field:
            out["field"] = sorted(k for k in fo.keys())
            out["sig"] = sorted(fo["/V"].get_object().keys())
            out["F"] = [str(fo.get("/F"))]
            out["Rect"] = [str(fo.get("/Rect"))]
    return out


async def main() -> None:
    base = synthetic_pdf()
    print("A. PBAD alone (AD-RB 1.3 dictionary)")
    a = await pbad_sign(base, "SignPort-pbad1")
    analysis(a, "A")
    print("   finalization binding (signature_field.py):", binding(a, "SignPort-pbad1"))
    await assess(a, "A")

    print("B. PBAD first, then the current Engine (generic ETSI) incremental signature")
    b = await engine_sign(a, "SignPort-generic2")
    analysis(b, "B")
    await assess(b, "B")

    print("C. Engine generic first, then PBAD via PdfCMSEmbedder; E6 post-condition on the result")
    c0 = await engine_sign(base, "SignPort-generic1")
    before = pdfsig.inspect_prior_signatures(c0)
    pdfsig.check_new_field(before, "SignPort-pbad2")
    c = await pbad_sign(c0, "SignPort-pbad2")
    try:
        pdfsig.verify_prior_signatures(c, new_field_name="SignPort-pbad2", before=before, original=c0)
        print("   verify_prior_signatures: OK")
    except pdfsig.PriorSignatureError as exc:
        print("   verify_prior_signatures FAILED:", exc)
    analysis(c, "C")
    await assess(c, "C")

    print("D. Certified P=1 document: mechanism-independent refusal")
    d0 = await asyncio.to_thread(pyhanko_sign, base, PKI.signer, (PKI.intermediate,), "Certifier", certify=True, docmdp=MDPPerm.NO_CHANGES)
    try:
        pdfsig.check_new_field(pdfsig.inspect_prior_signatures(d0), "SignPort-pbad3")
        print("   check_new_field: allowed (UNEXPECTED)")
    except pdfsig.PriorSignatureError as exc:
        print("   check_new_field refused:", exc)
    d = await pbad_sign(d0, "SignPort-pbad3")  # PdfCMSEmbedder itself does not refuse
    try:
        pdfsig.verify_prior_signatures(d, new_field_name="SignPort-pbad3", before=pdfsig.inspect_prior_signatures(d0), original=d0)
        print("   post-condition: OK (UNEXPECTED)")
    except pdfsig.PriorSignatureError as exc:
        print("   post-condition refused:", exc)

    print("E. Structure written by PdfSigner (Engine today) vs PdfCMSEmbedder (same field name)")
    p_engine = await prepare_external_signature(base, expected_document_sha256=sha256_hex(base), certificate_der=PKI.signer.der, chain_der=PKI.chain_der, field_name="SignPort-x")
    se = structure(p_engine.prepared_pdf, "SignPort-x")
    sp = structure(await pbad_sign(base, "SignPort-x"), "SignPort-x")
    for k in sorted(set(se) | set(sp)):
        print(f"   {k:8s} PdfSigner={se.get(k)}\n   {'':8s} Embedder ={sp.get(k)}")


asyncio.run(main())
