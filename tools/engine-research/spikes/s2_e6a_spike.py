import asyncio, sys
sys.path.insert(0, "tests")
from io import BytesIO
from asn1crypto import x509 as ax, keys as ak
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers
from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY
from pyhanko.sign.fields import FieldMDPSpec, FieldMDPAction, SigFieldSpec, MDPPerm
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature, read_certification_data
from pyhanko_certvalidator.registry import SimpleCertificateStore
from support.pki import build_lab_pki
from support.pdfs import synthetic_pdf
from signport_engine.pdf.external_signing import prepare_external_signature, sha256_hex

pki = build_lab_pki()
def key(i): return ak.PrivateKeyInfo.load(i.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
def signer(i): return signers.SimpleSigner(signing_cert=ax.Certificate.load(i.der), signing_key=key(i), cert_registry=SimpleCertificateStore.from_certs([ax.Certificate.load(pki.intermediate.der)]))
def sign(pdf, name, *, certify=False, perm=None, new_spec=None):
    meta = signers.PdfSignatureMetadata(field_name=name, subfilter=fields.SigSeedSubFilter.PADES, certify=certify, docmdp_permissions=perm or MDPPerm.FILL_FORMS)
    w = IncrementalPdfFileWriter(BytesIO(pdf))
    out = asyncio.run(signers.PdfSigner(meta, signer=signer(pki.other_signer), new_field_spec=new_spec).async_sign_pdf(w))
    return out.getvalue()
def prep(pdf):
    return asyncio.run(prepare_external_signature(pdf, expected_document_sha256=sha256_hex(pdf), certificate_der=pki.signer.der, chain_der=pki.chain_der, field_name="SignPort-abc"))
def review(pdf, label):
    r = PdfFileReader(BytesIO(pdf), strict=True)
    for name, val, ref in fields.enumerate_sig_fields(r, filled_status=True):
        if name == "SignPort-abc": continue
        s = EmbeddedPdfSignature(r, ref, name)
        s.compute_digest(); cov = s.evaluate_signature_coverage(); s.coverage = cov
        lock = s.sig_field.get("/Lock")
        res = s.evaluate_modifications(DEFAULT_DIFF_POLICY)
        lvl = getattr(res, "modification_level", res)
        print(f"  [{label}] {name}: coverage={cov.name} docmdp={s.docmdp_level} fieldmdp={s.fieldmdp} lock={'yes' if lock is not None else 'no'} -> {lvl}")
base = synthetic_pdf()
for perm in (MDPPerm.NO_CHANGES, MDPPerm.FILL_FORMS, MDPPerm.ANNOTATE):
    cert = sign(base, "Author", certify=True, perm=perm)
    print("certified", perm, read_certification_data(PdfFileReader(BytesIO(cert))).permission)
    try:
        p = prep(cert); print("  prepare ok, prefix", p.prepared_pdf.startswith(cert)); review(p.prepared_pdf, "prepared")
    except Exception as e: print("  prepare refused:", type(e).__name__, e)
approval = sign(base, "Approver", new_spec=SigFieldSpec("Approver", field_mdp_spec=FieldMDPSpec(FieldMDPAction.ALL), doc_mdp_update_value=None))
r = PdfFileReader(BytesIO(approval)); f=[x for x in fields.enumerate_sig_fields(r, filled_status=True)][0][2].get_object()
print("approval with field lock spec: /Lock in field?", "/Lock" in f, " /Reference in sig?", "/Reference" in f["/V"].get_object())
p = prep(approval); review(p.prepared_pdf, "fieldmdp-all")
inc = sign(base, "Approver", new_spec=SigFieldSpec("Approver", field_mdp_spec=FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]), doc_mdp_update_value=MDPPerm.NO_CHANGES))
r = PdfFileReader(BytesIO(inc)); f=[x for x in fields.enumerate_sig_fields(r, filled_status=True)][0][2].get_object(); print("lock dict:", f.get("/Lock"))
try:
    p = prep(inc); review(p.prepared_pdf, "lock-P1")
except Exception as e: print("  prepare refused:", type(e).__name__, e)
