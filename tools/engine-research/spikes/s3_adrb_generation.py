# Spike S3 (E7a, disposable): can pyHanko 0.38.2 interrupted signing produce a PAdES CMS that
# carries the AD-RB v1.3 policy identifier and the dictionary entries mandated by the PA?
# Synthetic PKI and PDF only. Not production code.
import asyncio
import os
import hashlib
import re
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[3] / "apps" / "engine"
sys.path.insert(0, str(ENGINE))
DL = Path(os.environ.get("SIGNPORT_ICP_ARTIFACTS", "icp-artifacts")).resolve()  # official files, never in Git

from asn1crypto import algos, cms, core  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, utils  # noqa: E402
from pyhanko.pdf_utils import generic  # noqa: E402
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter  # noqa: E402
from pyhanko.sign import fields  # noqa: E402
from pyhanko.sign.ades.api import CAdESSignedAttrSpec  # noqa: E402
from pyhanko.sign.ades.cades_asn1 import (  # noqa: E402
    SignaturePolicyId,
    SignaturePolicyIdentifier,
    SigPolicyQualifierInfo,
    SigPolicyQualifierInfos,
)
from pyhanko.sign.signers import cms_embedder  # noqa: E402
from pyhanko.sign.signers.pdf_byterange import SignatureObject  # noqa: E402
from pyhanko.sign.signers.pdf_cms import ExternalSigner, PdfCMSSignedAttributes  # noqa: E402
from pyhanko_certvalidator.registry import SimpleCertificateStore  # noqa: E402

from asn1crypto import x509 as asn1_x509  # noqa: E402
from tests.support.pdfs import synthetic_pdf  # noqa: E402
from tests.support.pki import build_lab_pki  # noqa: E402

# Values taken from the official artifact PA_PAdES_AD_RB_v1_3.der (sha256 23da544a...ace54dd).
PA_FILE = DL / "PA_PAdES_AD_RB_v1_3.der"
POLICY_OID = "2.16.76.1.7.1.11.1.3"
POLICY_URI = "http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der"


def tlv(b: bytes, off: int) -> tuple[int, int, int]:
    t, ln, o = b[off], b[off + 1], off + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln, o = int.from_bytes(b[o : o + n], "big"), o + n
    return t, o, ln


def internal_policy_hash(pa: bytes) -> tuple[bytes, bytes]:
    """(embedded signPolicyHash, recomputed SHA-256 over signPolicyHashAlg || signPolicyInfo)."""
    _, o, ln = tlv(pa, 0)
    kids, p = [], o
    while p < o + ln:
        _, oo, ll = tlv(pa, p)
        kids.append((p, oo, oo + ll))
        p = oo + ll
    embedded = pa[kids[2][1] : kids[2][2]]
    recomputed = hashlib.sha256(pa[kids[0][0] : kids[1][2]]).digest()
    return embedded, recomputed


def policy_attr(oid: str, digest: bytes, *, with_uri: bool = True) -> SignaturePolicyIdentifier:
    spid: dict[str, object] = {
        "sig_policy_id": oid,
        # DOC-ICP-15.03 Table A.1 note 3: no "parameters" in the hash AlgorithmIdentifier.
        "sig_policy_hash": algos.DigestInfo(
            {"digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha256", "parameters": None}), "digest": digest}
        ),
    }
    if with_uri:  # note 1: only one qualifier, of type spuri
        spid["sig_policy_qualifiers"] = SigPolicyQualifierInfos(
            [SigPolicyQualifierInfo({"sig_policy_qualifier_id": "sp_uri", "sig_qualifier": core.IA5String(POLICY_URI)})]
        )
    return SignaturePolicyIdentifier({"signature_policy_id": SignaturePolicyId(spid)})


async def prepare(pdf: bytes, signer_der: bytes, chain_der: list[bytes], policy: SignaturePolicyIdentifier):
    signer_cert = asn1_x509.Certificate.load(signer_der)
    chain = [asn1_x509.Certificate.load(d) for d in chain_der]
    ext = ExternalSigner(
        signing_cert=signer_cert,
        cert_registry=SimpleCertificateStore.from_certs([signer_cert, *chain]),
        signature_value=256,
        signature_mechanism=algos.SignedDigestAlgorithm({"algorithm": "sha256_rsa"}),
    )
    w = IncrementalPdfFileWriter(BytesIO(pdf), strict=True)
    cms_writer = cms_embedder.PdfCMSEmbedder().write_cms(field_name="SignPort-spike", writer=w)
    next(cms_writer)
    import datetime as dt

    sig_obj = SignatureObject(
        timestamp=dt.datetime.now(dt.UTC), subfilter=fields.SigSeedSubFilter.PBAD_PADES, bytes_reserved=16384
    )
    sig_obj[generic.pdf_name("/Filter")] = generic.pdf_name("/PBAD_PAdES")  # mandated by the PA extension
    cms_writer.send(cms_embedder.SigObjSetup(sig_placeholder=sig_obj))
    prep_digest, output = cms_writer.send(cms_embedder.SigIOSetup(md_algorithm="sha256", in_place=False))
    attrs = await ext.signed_attrs(
        prep_digest.document_digest,
        "sha256",
        attr_settings=PdfCMSSignedAttributes(cades_signed_attrs=CAdESSignedAttrSpec(signature_policy_identifier=policy)),
        use_pades=True,
    )
    return ext, cms_writer, prep_digest, output, attrs


async def finish(ext: ExternalSigner, cms_writer, attrs: cms.CMSAttributes, signature: bytes) -> bytes:
    ext._signature_value = signature  # spike only: the Engine builds a new ExternalSigner with the value
    sig_cms = await ext.async_sign_prescribed_attributes("sha256", signed_attrs=attrs)
    cms_writer.send(sig_cms)
    return b""


def independent_checks(signed_pdf: bytes, signer, pa_hash: bytes) -> list[str]:
    out: list[str] = []
    m = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", signed_pdf)
    a, b, c, d = (int(x) for x in m.groups())
    covered = signed_pdf[a : a + b] + signed_pdf[c : c + d]
    gap = signed_pdf[a + b : c]
    cms_der = bytes.fromhex(gap[1:-1].decode().rstrip("0") + ("0" if len(gap[1:-1].decode().rstrip("0")) % 2 else ""))
    ci = cms.ContentInfo.load(cms_der)
    sd = ci["content"]
    si = sd["signer_infos"][0]
    sa = si["signed_attrs"]
    types = [a["type"].dotted for a in sa]
    out.append(f"signed attr OIDs (DER order): {types}")
    want = {"1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.16.2.47", "1.2.840.113549.1.9.16.2.15"}
    out.append(f"exactly the 4 mandated attrs: {set(types) == want and len(types) == 4}")
    out.append(f"signingTime absent: {'1.2.840.113549.1.9.5' not in types}")
    out.append(f"cms_algorithm_protection absent: {'1.2.840.113549.1.9.52' not in types}")
    md = [a for a in sa if a["type"].native == "message_digest"][0]["values"][0].native
    out.append(f"messageDigest == SHA-256(ByteRange): {md == hashlib.sha256(covered).digest()}")
    pol = [a for a in sa if a["type"].dotted == "1.2.840.113549.1.9.16.2.15"][0]["values"][0]
    spid = pol.chosen
    out.append(f"policy OID: {spid['sig_policy_id'].dotted}")
    hd = spid["sig_policy_hash"]
    out.append(f"policy hash alg: {hd['digest_algorithm']['algorithm'].dotted}; parameters absent: {bytes.fromhex('300b0609608648016503040201') == hd['digest_algorithm'].dump()}")
    out.append(f"policy hash == PA internal hash: {hd['digest'].native == pa_hash}")
    q = spid["sig_policy_qualifiers"]
    out.append(f"qualifiers: {[(x['sig_policy_qualifier_id'].dotted, x['sig_qualifier'].native) for x in q]}")
    scv2 = [a for a in sa if a["type"].dotted == "1.2.840.113549.1.9.16.2.47"][0]["values"][0]
    certs = scv2["certs"]
    cert_hash = certs[0]["cert_hash"].native
    out.append(f"signingCertificateV2: {len(certs)} ESSCertIDv2; hash == SHA-256(signer cert): {cert_hash == hashlib.sha256(signer.der).digest()}; hashAlgorithm encoded: {certs[0]['hash_algorithm'].contents is not None and len(certs[0]['hash_algorithm'].contents or b'') > 0}")
    der = sa.untag().dump()
    out.append(f"signed attrs re-encode identically (DER canonical): {cms.CMSAttributes.load(der).dump(force=True) == der}")
    attrs_digest = hashlib.sha256(der).digest()
    try:
        signer.cert.public_key().verify(si["signature"].native, attrs_digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        out.append("RSA PKCS#1 v1.5 over SHA-256(signed attrs): VALID")
    except Exception as exc:  # noqa: BLE001
        out.append(f"RSA verification FAILED: {exc!r}")
    out.append(f"SignedData.certificates contains signer: {any(c.chosen.dump() == signer.der for c in sd['certificates'])}")
    out.append(f"digest algorithm: {si['digest_algorithm']['algorithm'].native}; signature algorithm: {si['signature_algorithm']['algorithm'].native}")
    sigdict = signed_pdf[max(0, a + b - 2000) : c + 2000]  # the signature dictionary surrounds /Contents
    out.append(f"/Filter /PBAD_PAdES present: {b'/Filter /PBAD_PAdES' in sigdict}; /SubFilter /PBAD.PAdES present: {b'/SubFilter /PBAD.PAdES' in sigdict}; /Type /Sig: {b'/Type /Sig' in sigdict}; /M present: {b'/M (D:' in sigdict}")
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "c.der").write_bytes(cms_der)
        Path(tmp, "data").write_bytes(covered)
        r = subprocess.run(["openssl", "cms", "-verify", "-inform", "DER", "-in", f"{tmp}/c.der", "-content", f"{tmp}/data", "-binary", "-noverify", "-out", "/dev/null"], capture_output=True, text=True)
        out.append(f"openssl cms -verify (math, -noverify chain): {r.stderr.strip() or r.returncode}")
    return out


async def main() -> None:
    pa = PA_FILE.read_bytes()
    embedded, recomputed = internal_policy_hash(pa)
    print(f"PA sha256(file)={hashlib.sha256(pa).hexdigest()}")
    print(f"internal signPolicyHash={embedded.hex()} recomputed={recomputed.hex()} equal={embedded == recomputed}")
    pki = build_lab_pki()
    signer, inter = pki.signer, pki.intermediate
    pdf = synthetic_pdf()
    ext, cms_writer, prep, output, attrs = await prepare(pdf, signer.der, [inter.der], policy_attr(POLICY_OID, embedded))
    der = attrs.dump()
    raw = signer.key.sign(hashlib.sha256(der).digest(), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    await finish(ext, cms_writer, attrs, raw)
    output.seek(0)
    signed = output.read()
    print(f"prepared reserved region: {prep.reserved_region_start}..{prep.reserved_region_end}; signed PDF {len(signed)} bytes")
    for line in independent_checks(signed, signer, embedded):
        print(" -", line)
    # pyHanko's own reading of the result
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature

    r = PdfFileReader(BytesIO(signed))
    emb: EmbeddedPdfSignature = r.embedded_signatures[0]
    emb.compute_integrity_info()
    info = emb.summarise_integrity_info()
    print(f" - pyHanko integrity summary: coverage={info['coverage'].name} docmdp_ok={info.get('docmdp_ok')} subfilter={emb.sig_object.get('/SubFilter')} filter={emb.sig_object.get('/Filter')}")
    from pyhanko.sign.validation.generic_cms import validate_sig_integrity

    intact, valid = validate_sig_integrity(emb.signer_info, emb.signer_cert, "data", emb.compute_digest())
    print(f" - pyHanko validate_sig_integrity: intact={intact} valid={valid}")
    Path(os.environ.get("SIGNPORT_SPIKE_OUT", ".")).joinpath("s3_out.pdf").write_bytes(signed)


if __name__ == "__main__":
    asyncio.run(main())
