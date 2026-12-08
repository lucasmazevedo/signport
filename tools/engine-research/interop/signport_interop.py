# SPDX-License-Identifier: AGPL-3.0-or-later
# ruff: noqa: S603, S607, S112 - development tool: fixed argv (openssl, git), no shell
"""P1 E8 interoperability harness (development only; never shipped, never a public API).

Drives the REAL Engine (``signport_engine``) step by step, each step in its own process, inside
a private working directory OUTSIDE the repository. It is not a second Engine: preparation,
completion, publication and validation are the Engine's own code paths (E4/E7b/E7c). It does
not anticipate the E9 HTTP API and is no substitute for the Desktop.

Steps (plan ``docs/plans/P1-E8-real-certificate-interoperability.md``)::

    H=tools/engine-research/interop/signport_interop.py; U="uv run --project apps/engine python"
    $U $H init      /abs/w [--online-revocation]
    $U $H provision /abs/w --roots v5.crt v12.crt --lpa LPA_PAdES.der --lpa-signature LPA_PAdES.p7s \\
                           --pa PA_PAdES_AD_RB_v1_3.der [--lpa-chain ca.der ...] [--lpa-crl x.crl ...]
    $U $H pdf       /abs/w
    S=tools/engine-research/interop/external_signer.py
    $U $S export-public /abs/w --pkcs12 /abs/cert.pfx      # signer process: public certificates only
    $U $H diagnose  /abs/w [--chain ca.der ...] [--crl x.crl ...]
    $U $H prepare   /abs/w [--name main] [--input /abs/w/main.signed.pdf]    # process A
    $U $S sign      /abs/w --pkcs12 /abs/cert.pfx [--name main]              # signer process
    $U $H complete  /abs/w [--name main]                                     # process B
    $U $H verify    /abs/w [--name main] [--crl x.crl ...]
    $U $H cleanup   /abs/w

Safety: the PKCS#12, its private key and its password never enter this module or any process
that imports the Engine (``external_signer.py`` opens it in its own process and exports only the
public certificates, or signs). Every file is private (umask 077) inside a 0700 directory.
Output is sanitized:
never a name, CPF/CNPJ, full serial number or certificate dump. Nothing is uploaded; there is
no network access except the Engine's own guarded revocation fetching when ``init`` was given
``--online-revocation`` (E5c policy). The official artifacts are supplied by the operator.
"""

import argparse
import asyncio
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from io import BytesIO
from pathlib import Path
from typing import Any, cast

from asn1crypto import cms
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding

MARKER = ".signport-interop"
MARKER_TEXT = b"SignPort E8 interop workdir; delete with the cleanup command\n"
POLICY_LABEL = "icpbr-pades-rb"
REPO = Path(__file__).resolve().parents[3]
SIGNING_PURPOSES = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.36", "2.5.29.37.0"}
MANDATED_ATTRIBUTES = {
    "1.2.840.113549.1.9.3",  # contentType
    "1.2.840.113549.1.9.4",  # messageDigest
    "1.2.840.113549.1.9.16.2.47",  # signingCertificateV2
    "1.2.840.113549.1.9.16.2.15",  # sigPolicyId
}
SYNTHETIC_TEXT = "SignPort E8 interoperability sample - synthetic document without personal data"
_BYTE_RANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")


class Refused(Exception):
    pass


# ------------------------------------------------------------------ private files
def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def _outside_repo(path: Path) -> None:
    real, repo, home = path.resolve(), REPO.resolve(), Path.home().resolve()
    if real == repo or repo in real.parents:
        raise Refused("the working directory must be outside the repository")
    if real == home or real in home.parents:
        raise Refused("the working directory must not be the home directory or one of its parents")


def _workdir(path: Path) -> Path:
    """Absolute, real (not a symlink), owned by this user, 0700, outside the repository and
    carrying the exact marker written by init."""
    if not path.is_absolute():
        raise Refused("the working directory must be an absolute path")
    if path.is_symlink() or not path.is_dir():
        raise Refused("not an initialized interop directory (run init)")
    _outside_repo(path)
    st = path.stat()
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Refused("the working directory must be owned by this user and private (0700)")
    marker = path / MARKER
    if marker.is_symlink() or not marker.is_file() or marker.read_bytes() != MARKER_TEXT:
        raise Refused("not an initialized interop directory (run init)")
    return path


def _config(w: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((w / "config.json").read_text()))


def _save_config(w: Path, cfg: dict[str, Any]) -> None:
    _write_private(w / "config.json", json.dumps(cfg, indent=2, sort_keys=True).encode())


def _env(w: Path) -> dict[str, str]:
    cfg = _config(w)
    env = {
        "ENGINE_DATA_DIR": str(w / "engine"),
        "ENGINE_INSTANCE_ID": cfg["instance_id"],
        "ENGINE_STATE_KEY": cfg["state_key"],
        "ENGINE_STATE_KEY_ID": "interop1",
        "ENGINE_REVOCATION_FETCH": "on" if cfg["online_revocation"] else "off",
    }
    for key in ("ENGINE_TRUST_BUNDLE_DIR", "ENGINE_TRUST_BUNDLE_SHA256"):
        if key in cfg:
            env[key] = cfg[key]
    for key in ("ENGINE_POLICY_BUNDLE_DIR", "ENGINE_POLICY_BUNDLE_SHA256"):
        if key in cfg:
            env[key] = cfg[key]
    return env


def _out(doc: dict[str, Any]) -> None:
    print(json.dumps(doc, indent=2, sort_keys=True, default=str))


# ------------------------------------------------------------------ init / cleanup
def cmd_init(w: Path, *, online_revocation: bool) -> dict[str, Any]:
    if not w.is_absolute():
        raise Refused("the working directory must be an absolute path")
    if w.exists() or w.is_symlink():
        raise Refused("the working directory already exists")
    if not w.parent.is_dir():
        raise Refused("the parent of the working directory must exist")
    _outside_repo(w.parent.resolve(strict=True) / w.name)
    w.mkdir(mode=0o700)
    os.chmod(w, 0o700)
    _write_private(w / MARKER, MARKER_TEXT)
    cfg = {
        "instance_id": str(uuid.uuid4()),
        "state_key": base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="),
        "online_revocation": online_revocation,
    }
    _save_config(w, cfg)
    return {"workdir": str(w), "online_revocation": online_revocation}


def cmd_cleanup(w: Path) -> dict[str, Any]:
    w = _workdir(w)
    shutil.rmtree(w)
    return {"removed": str(w), "note": "files were unlinked; storage-level wiping is not guaranteed"}


# ------------------------------------------------------------------ provisioning
def _copy_into(directory: Path, name: str, source: Path) -> dict[str, str]:
    data = source.read_bytes()
    _write_private(directory / name, data)
    return {"file": name, "sha256": hashlib.sha256(data).hexdigest()}


def cmd_provision(
    w: Path,
    *,
    roots: list[Path],
    lpa: Path,
    lpa_signature: Path,
    pa: Path,
    lpa_chain: list[Path],
    lpa_crls: list[Path],
    version: str,
) -> dict[str, Any]:
    from signport_engine.policies.icp_brasil.trust_bundle import build_trust_bundle
    from signport_engine.service import open_engine

    w = _workdir(w)
    bundles = w / "bundles"
    bundles.mkdir(mode=0o700, exist_ok=True)
    trust_sha = build_trust_bundle(roots, bundles / "trust", version=version)
    policies = bundles / "policies"
    policies.mkdir(mode=0o700)
    manifest = {
        "format": 1,
        "bundle_id": "icp-brasil-policies",
        "version": version,
        "lpa": _copy_into(policies, "LPA_PAdES.der", lpa),
        "lpa_signature": _copy_into(policies, "LPA_PAdES.p7s", lpa_signature),
        "policies": [_copy_into(policies, "PA_PAdES_AD_RB_v1_3.der", pa)],
        "certificates": [_copy_into(policies, f"ca_{i}.der", p) for i, p in enumerate(lpa_chain)],
        "crls": [_copy_into(policies, f"crl_{i}.crl", p) for i, p in enumerate(lpa_crls)],
        "ocsps": [],
    }
    raw = json.dumps(manifest, sort_keys=True).encode()
    _write_private(policies / "manifest.json", raw)
    cfg = _config(w)
    cfg.update(
        {
            "ENGINE_TRUST_BUNDLE_DIR": str(bundles / "trust"),
            "ENGINE_TRUST_BUNDLE_SHA256": trust_sha,
            "ENGINE_POLICY_BUNDLE_DIR": str(policies),
            "ENGINE_POLICY_BUNDLE_SHA256": hashlib.sha256(raw).hexdigest(),
        }
    )
    _save_config(w, cfg)
    engine = open_engine(_env(w))  # loads and checks both bundles (fail closed)
    accepted = asyncio.run(engine.accept_policy_lpa())  # authenticates the LPA now (D-05)
    return {
        "trust_bundle_sha256": trust_sha,
        "policy_bundle_sha256": hashlib.sha256(raw).hexdigest(),
        "lpa_accepted": True,
        "lpa_sequence": accepted.sequence,
        "lpa_sha256": accepted.lpa_sha256,
        "lpa_next_update": accepted.next_update.isoformat(),
        "lpa_signer_certificate_sha256_prefix": accepted.signer_certificate_sha256[:16],
        "registry_sha256": accepted.registry_sha256,
    }


# ------------------------------------------------------------------ synthetic PDF
def synthetic_pdf() -> bytes:
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.generic import pdf_name
    from pyhanko.pdf_utils.writer import PdfFileWriter

    writer = PdfFileWriter(stream_xrefs=False)
    font = writer.add_object(
        generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Font"),
                pdf_name("/Subtype"): pdf_name("/Type1"),
                pdf_name("/BaseFont"): pdf_name("/Helvetica"),
            }
        )
    )
    content = f"BT /F1 11 Tf 56 760 Td ({SYNTHETIC_TEXT}) Tj ET".encode("ascii")
    page = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject([generic.NumberObject(v) for v in (0, 0, 595, 842)]),
            pdf_name("/Contents"): writer.add_object(generic.StreamObject(stream_data=content)),
            pdf_name("/Resources"): generic.DictionaryObject(
                {pdf_name("/Font"): generic.DictionaryObject({pdf_name("/F1"): font})}
            ),
        }
    )
    writer.insert_page(page)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def cmd_pdf(w: Path) -> dict[str, Any]:
    w = _workdir(w)
    pdf = synthetic_pdf()
    _write_private(w / "input.pdf", pdf)
    return {"input": "input.pdf", "sha256": hashlib.sha256(pdf).hexdigest(), "bytes": len(pdf)}


# ------------------------------------------------------------------ certificate diagnosis
def _key_summary(cert: x509.Certificate) -> dict[str, Any]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return {"type": "RSA", "bits": key.key_size}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"type": "EC", "bits": key.key_size}
    if isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        return {"type": "EdDSA", "bits": None}
    return {"type": "other", "bits": None}


def _usage_summary(cert: x509.Certificate) -> dict[str, Any]:
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        key_usage = {
            "digitalSignature": ku.digital_signature,
            "nonRepudiation": ku.content_commitment,
            "keyCertSign": ku.key_cert_sign,
        }
    except x509.ExtensionNotFound:
        key_usage = None
    try:
        eku = {o.dotted_string for o in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value}
        eku_status = "compatible" if eku & SIGNING_PURPOSES else "incompatible"
    except x509.ExtensionNotFound:
        eku_status = "absent"
    try:
        ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = False
    return {"key_usage": key_usage, "eku": eku_status, "ca": ca}


def _anchor_name(chain: list[x509.Certificate], roots: dict[str, x509.Certificate]) -> str | None:
    """Which pinned root (by the trust bundle) issued the top of the supplied chain, if any."""
    for top in reversed(chain):
        for name, root in roots.items():
            try:
                top.verify_directly_issued_by(root)
                return name
            except Exception:  # noqa: BLE001 - not issued by this root (or unsupported algorithm)
                continue
    return None


def cmd_diagnose(w: Path, *, chain_files: list[Path], crl_files: list[Path]) -> dict[str, Any]:
    """Public certificates only: ``external_signer.py export-public`` wrote them to ``public/``;
    this process never opens the PKCS#12. Extra chain files (DER) are added to ``public/``."""
    from signport_engine.policies.icp_brasil.holder import holder_identity
    from signport_engine.service import open_engine
    from signport_engine.validation.policy import ICP_BRASIL_PROFILE, RevocationEvidence
    from signport_engine.validation.service import CertificateService
    from signport_engine.validation.trust import load_trust_store_from_env

    w = _workdir(w)
    public = w / "public"
    if not (public / "signer.der").is_file():
        raise Refused("run external_signer.py export-public first")
    for i, path in enumerate(chain_files):
        der = x509.load_der_x509_certificate(path.read_bytes()).public_bytes(Encoding.DER)
        _write_private(public / f"chain_x{i}.der", der)
    signer_der, chain_der = _public_chain(w)
    cert = x509.load_der_x509_certificate(signer_der)
    chain = [x509.load_der_x509_certificate(d) for d in chain_der]
    env = _env(w)
    trust = load_trust_store_from_env(env)
    roots = {}
    for anchor in trust.anchors:
        root = x509.load_der_x509_certificate(anchor.der)
        roots[f"root-{anchor.sha256[:12]}"] = root
    engine = open_engine(env)
    service = CertificateService(trust, engine.clock, profile=ICP_BRASIL_PROFILE, settings=engine.settings)
    evidence = RevocationEvidence(crls=tuple(p.read_bytes() for p in crl_files))
    result = asyncio.run(
        service.validate(signer_der, [c.public_bytes(Encoding.DER) for c in chain], evidence=evidence)
    )
    now = engine.clock.now()
    return {
        "certificate_sha256_prefix": hashlib.sha256(signer_der).hexdigest()[:16],
        "key": _key_summary(cert),
        "usage": _usage_summary(cert),
        "validity_now": cert.not_valid_before_utc <= now <= cert.not_valid_after_utc,
        "days_until_expiry": (cert.not_valid_after_utc - now).days,
        "holder_identification": holder_identity(signer_der).status.value,  # never the value
        "chain_certificates_supplied": len(chain),
        "anchor": _anchor_name([cert, *chain], roots),
        "engine_checks_icp_profile": result["checks"],
        "engine_decision": result["decision"],
        "online_revocation": _config(w)["online_revocation"],
    }


# ------------------------------------------------------------------ process A / B
def _public_chain(w: Path) -> tuple[bytes, tuple[bytes, ...]]:
    public = w / "public"
    signer = (public / "signer.der").read_bytes()
    chain = tuple(p.read_bytes() for p in sorted(public.glob("chain_*.der")) if not p.is_symlink())
    return signer, chain


def cmd_prepare(w: Path, *, name: str, input_path: Path | None) -> dict[str, Any]:
    from signport_engine.service import open_engine

    w = _workdir(w)
    source = input_path or (w / "input.pdf")
    if source.is_symlink() or source.resolve().parent != w.resolve():
        raise Refused("the input must be a file directly inside the working directory")
    for stale in (
        f"{name}.signature.bin",
        f"{name}.signed.pdf",
        f"{name}.evidence.json",
        f"{name}.signed_attrs.der",
        f"{name}.prepared.pdf",
    ):
        (w / stale).unlink(missing_ok=True)  # never mix a new preparation with old results
    pdf = source.read_bytes()
    signer, chain = _public_chain(w)
    engine = open_engine(_env(w))
    view = asyncio.run(
        engine.prepare(
            pdf,
            document_version_id=str(uuid.uuid4()),
            expected_document_sha256=hashlib.sha256(pdf).hexdigest(),
            certificate_der=signer,
            chain_der=chain,
            policy=POLICY_LABEL,
        )
    )
    prep = {
        "preparation_id": view.record.preparation_id,
        "signed_attributes_digest_b64": view.signed_attributes_digest_b64,
        "certificate_sha256": view.record.certificate_sha256,
        "input": source.name,
        "input_sha256": hashlib.sha256(pdf).hexdigest(),
    }
    # Public material the external signer re-derives the digest from (it never trusts prep.json
    # alone): the exact DER signed attributes and the prepared PDF with its zero placeholder.
    # Read through the Engine's own authenticated decryption (development tool only).
    loaded = engine._load_prepared(engine.repository.get(view.record.preparation_id))  # pyright: ignore[reportPrivateUsage]
    _write_private(w / f"{name}.signed_attrs.der", loaded.prepared.signed_attrs_der)
    _write_private(w / f"{name}.prepared.pdf", loaded.prepared.prepared_pdf)
    _write_private(w / f"{name}.prep.json", json.dumps(prep, indent=2).encode())
    return {k: v for k, v in prep.items() if k != "certificate_sha256"}


def cmd_complete(w: Path, *, name: str) -> dict[str, Any]:
    from signport_engine.service import open_engine

    w = _workdir(w)
    prep = json.loads((w / f"{name}.prep.json").read_text())
    signature = (w / f"{name}.signature.bin").read_bytes()
    engine = open_engine(_env(w))  # a NEW process: resumes the encrypted preparation
    done = asyncio.run(
        engine.complete(
            prep["preparation_id"],
            attempt_id=str(uuid.uuid4()),
            signature=signature,
            signature_algorithm="RSA_PKCS1_V1_5",
            certificate_sha256=prep["certificate_sha256"],
        )
    )
    signed = engine.read_artifact(done.record.preparation_id)
    _write_private(w / f"{name}.signed.pdf", signed)
    return {"signed": f"{name}.signed.pdf", "state": done.record.status.value, "bytes": len(signed)}


# ------------------------------------------------------------------ independent verification
def _tlv(b: bytes, off: int) -> tuple[int, int, int]:
    tag, length, o = b[off], b[off + 1], off + 2
    if length & 0x80:
        n = length & 0x7F
        length, o = int.from_bytes(b[o : o + n], "big"), o + n
    return tag, o, length


def pa_facts(pa: bytes) -> tuple[str, bytes]:
    """(policy OID, internal hash = SHA-256 of signPolicyHashAlg || signPolicyInfo), computed
    independently of the Engine from the PA file (DOC-ICP-15.03 Table A.1 note 2)."""
    _, o, length = _tlv(pa, 0)
    kids, p = [], o
    while p < o + length:
        _, oo, ll = _tlv(pa, p)
        kids.append((p, oo, oo + ll))
        p = oo + ll
    info_start = kids[1][1]
    _, oid_off, oid_len = _tlv(pa, info_start)
    from asn1crypto.core import ObjectIdentifier

    oid = ObjectIdentifier.load(pa[info_start : oid_off + oid_len]).dotted
    return oid, hashlib.sha256(pa[kids[0][0] : kids[1][2]]).digest()


def _der_length(der: bytes) -> int:
    first = der[1]
    if first < 0x80:
        return 2 + first
    n = first & 0x7F
    return 2 + n + int.from_bytes(der[2 : 2 + n], "big")


_OPENSSL_ERRORS = (  # fixed texts only: never echo OpenSSL output (it may name the subject)
    "unable to get local issuer certificate",
    "unable to get issuer certificate",
    "certificate has expired",
    "certificate is not yet valid",
    "unsupported certificate purpose",
    "self-signed certificate in certificate chain",
    "certificate signature failure",
    "digest failure",
    "signature failure",
)


def independent_checks(
    signed: bytes,
    original: bytes,
    signer_der: bytes,
    pa: bytes,
    roots_pem: bytes,
    chain_pem: bytes,
    workdir: Path,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m = list(_BYTE_RANGE.finditer(signed))[-1]
    a, b, c, d = (int(x) for x in m.groups())
    out["byte_range_covers_all_but_contents"] = a == 0 and c + d == len(signed) and c > a + b
    out["original_preserved_as_prefix"] = signed.startswith(original)
    gap = signed[a + b : c]
    raw = bytes.fromhex(gap[1:-1].decode("ascii"))
    cms_der = raw[: _der_length(raw)]
    out["contents_padding_zero"] = not any(raw[len(cms_der) :])
    covered = signed[a : a + b] + signed[c : c + d]
    info = cms.ContentInfo.load(cms_der, strict=True)
    sd = info["content"]
    out["detached"] = sd["encap_content_info"]["content"].native is None
    out["signer_infos"] = len(sd["signer_infos"])
    si = sd["signer_infos"][0]
    attrs = si["signed_attrs"]
    types = [x["type"].dotted for x in attrs]
    out["signed_attributes_exactly_mandated"] = set(types) == MANDATED_ATTRIBUTES and len(types) == 4
    out["signing_time_absent"] = "1.2.840.113549.1.9.5" not in types

    def value(oid: str) -> Any:
        return next(x for x in attrs if x["type"].dotted == oid)["values"][0]

    out["content_type_id_data"] = value("1.2.840.113549.1.9.3").dotted == "1.2.840.113549.1.7.1"
    out["message_digest_matches_byte_range"] = (
        value("1.2.840.113549.1.9.4").native == hashlib.sha256(covered).digest()
    )
    scv2 = value("1.2.840.113549.1.9.16.2.47")["certs"]
    out["signing_certificate_v2_single_and_matches_signer"] = (
        len(scv2) == 1 and scv2[0]["cert_hash"].native == hashlib.sha256(signer_der).digest()
    )
    spid = value("1.2.840.113549.1.9.16.2.15").chosen
    policy_oid, internal = pa_facts(pa)
    out["policy_oid"] = spid["sig_policy_id"].dotted
    out["policy_oid_matches_pa"] = spid["sig_policy_id"].dotted == policy_oid
    out["policy_hash_is_pa_internal_hash"] = spid["sig_policy_hash"]["digest"].native == internal
    out["policy_hash_is_not_file_hash"] = (
        spid["sig_policy_hash"]["digest"].native != hashlib.sha256(pa).digest()
    )
    out["policy_hash_algorithm"] = spid["sig_policy_hash"]["digest_algorithm"]["algorithm"].dotted
    out["digest_algorithms"] = [
        {"oid": x["algorithm"].dotted, "parameters": x["parameters"].dump().hex() or "absent"}
        for x in sd["digest_algorithms"]
    ]
    out["signer_digest_algorithm"] = {
        "oid": si["digest_algorithm"]["algorithm"].dotted,
        "parameters": si["digest_algorithm"]["parameters"].dump().hex() or "absent",
    }
    out["signature_algorithm"] = {
        "oid": si["signature_algorithm"]["algorithm"].dotted,
        "parameters": si["signature_algorithm"]["parameters"].dump().hex() or "absent",
    }
    der_attrs = attrs.untag().dump()
    out["signed_attributes_der_canonical"] = cms.CMSAttributes.load(der_attrs).dump(force=True) == der_attrs
    window = signed[max(0, a + b - 4096) : c + 4096]
    out["filter_pbad"] = b"/Filter /PBAD_PAdES" in window
    out["subfilter_pbad"] = b"/SubFilter /PBAD.PAdES" in window
    # pyHanko writes the date as a literal string with ":" octal-escaped ("(D\\072...)"): same value.
    m_entry = re.search(rb"/M\s*\(D(?::|\\072)(\d{14})", window)
    out["m_present"] = m_entry is not None
    out["m_colon_octal_escaped"] = m_entry is not None and b"\\072" in m_entry.group(0)
    out["forbidden_cert_r_prop_absent"] = not any(k in window for k in (b"/Cert ", b"/R ", b"/Prop_AuthType"))
    with tempfile.TemporaryDirectory(prefix="openssl-", dir=workdir) as tmp:
        t = Path(tmp)
        os.chmod(t, 0o700)
        (t / "c.der").write_bytes(cms_der)
        (t / "data").write_bytes(covered)
        (t / "roots.pem").write_bytes(roots_pem)
        (t / "chain.pem").write_bytes(chain_pem or roots_pem)
        base = [
            "openssl",
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            str(t / "c.der"),
            "-content",
            str(t / "data"),
            "-out",
            os.devnull,
        ]
        math = subprocess.run([*base, "-noverify"], capture_output=True, text=True, check=False)
        full = subprocess.run(
            [*base, "-CAfile", str(t / "roots.pem"), "-certfile", str(t / "chain.pem"), "-purpose", "any"],
            capture_output=True,
            text=True,
            check=False,
        )
    out["openssl_signature_math"] = math.returncode == 0
    out["openssl_chain_to_pinned_roots"] = full.returncode == 0
    if full.returncode != 0:
        out["openssl_chain_error"] = next(
            (known for known in _OPENSSL_ERRORS if known in full.stderr), "other (not reproduced here)"
        )
    return out


def _pem(ders: list[bytes]) -> bytes:
    return b"".join(x509.load_der_x509_certificate(d).public_bytes(Encoding.PEM) for d in ders)


def cmd_verify(w: Path, *, name: str, crl_files: list[Path]) -> dict[str, Any]:
    from signport_engine.service import open_engine
    from signport_engine.validation.policy import RevocationEvidence
    from signport_engine.validation.service import open_validation
    from signport_engine.validation.trust import load_trust_store_from_env

    w = _workdir(w)
    prep = json.loads((w / f"{name}.prep.json").read_text())
    signed = (w / f"{name}.signed.pdf").read_bytes()
    original = (w / prep["input"]).read_bytes()
    signer, chain = _public_chain(w)
    env = _env(w)
    trust = load_trust_store_from_env(env)
    pa = (Path(env["ENGINE_POLICY_BUNDLE_DIR"]) / "PA_PAdES_AD_RB_v1_3.der").read_bytes()
    independent = independent_checks(
        signed, original, signer, pa, _pem([a.der for a in trust.anchors]), _pem(list(chain)), w
    )
    engine = open_engine(env)
    validation, _ = open_validation(env, engine)
    report = asyncio.run(
        validation.validate_pdf(
            signed,
            expected_sha256=hashlib.sha256(signed).hexdigest(),
            expected_policy=POLICY_LABEL,
            expected_certificate_sha256=prep["certificate_sha256"],
            evidence=RevocationEvidence(crls=tuple(p.read_bytes() for p in crl_files)),
            extra_certificates=chain,
        )
    )
    signatures = []
    for s in report.signatures:
        rules = (
            {r.rule.value: [r.check.status.value, r.check.code] for r in s.policy_evidence.rules}
            if s.policy_evidence is not None
            else None
        )
        signatures.append(
            {
                "checks": {k: [v.status.value, v.code] for k, v in s.checks.items()},
                "decision": s.decision.value,
                "policy_rules": rules,
                "policy_diagnostics": list(s.policy_evidence.diagnostics) if s.policy_evidence else [],
            }
        )
    evidence = {
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "engine_commit": _git_commit(),
        "versions": _versions(),
        "policy_label": POLICY_LABEL,
        "input_sha256": prep["input_sha256"],
        "independent": independent,
        "engine_decision": report.decision.value,
        "engine_signatures": signatures,
        "normative_context": None
        if report.normative is None
        else {"status": report.normative.context_status, "lpa_sequence": report.normative.lpa_sequence},
        "online_revocation": _config(w)["online_revocation"],
    }
    _write_private(w / f"{name}.evidence.json", json.dumps(evidence, indent=2, default=str).encode())
    return evidence


def _git_commit() -> str:
    r = subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=False
    )
    dirty = subprocess.run(
        ["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True, text=True, check=False
    )
    return r.stdout.strip() + ("+uncommitted" if dirty.stdout.strip() else "")


def _versions() -> dict[str, str]:
    from importlib.metadata import version

    import cryptography

    ssl = subprocess.run(["openssl", "version"], capture_output=True, text=True, check=False).stdout.strip()
    return {
        "python": sys.version.split()[0],
        "pyhanko": version("pyhanko"),
        "pyhanko-certvalidator": version("pyhanko-certvalidator"),
        "cryptography": cryptography.__version__,
        "openssl": ssl,
    }


# ------------------------------------------------------------------ CLI
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SignPort E8 interoperability harness (development only)")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init")
    p.add_argument("workdir", type=Path)
    p.add_argument("--online-revocation", action="store_true")
    p = sub.add_parser("provision")
    p.add_argument("workdir", type=Path)
    p.add_argument("--roots", nargs="+", type=Path, required=True)
    p.add_argument("--lpa", type=Path, required=True)
    p.add_argument("--lpa-signature", type=Path, required=True)
    p.add_argument("--pa", type=Path, required=True)
    p.add_argument("--lpa-chain", nargs="*", type=Path, default=[])
    p.add_argument("--lpa-crl", nargs="*", type=Path, default=[])
    p.add_argument("--version", default=dt.date.today().strftime("%Y.%m.%d"))
    p = sub.add_parser("pdf")
    p.add_argument("workdir", type=Path)
    p = sub.add_parser("diagnose")
    p.add_argument("workdir", type=Path)
    p.add_argument("--chain", nargs="*", type=Path, default=[])
    p.add_argument("--crl", nargs="*", type=Path, default=[])
    for name in ("prepare", "complete", "verify"):
        p = sub.add_parser(name)
        p.add_argument("workdir", type=Path)
        p.add_argument("--name", default="main")
        if name == "prepare":
            p.add_argument("--input", type=Path)
        if name == "verify":
            p.add_argument("--crl", nargs="*", type=Path, default=[])
    p = sub.add_parser("cleanup")
    p.add_argument("workdir", type=Path)
    args = parser.parse_args(argv)
    os.umask(0o077)  # every file the Engine creates in the workdir is private too
    if args.command == "prepare" and args.name in {"input", "config"}:
        parser.error("reserved name")
    if hasattr(args, "name") and not re.fullmatch(r"[a-z0-9-]{1,32}", args.name):
        parser.error("--name must match [a-z0-9-]{1,32}")
    try:
        match args.command:
            case "init":
                result = cmd_init(args.workdir, online_revocation=args.online_revocation)
            case "provision":
                result = cmd_provision(
                    args.workdir,
                    roots=args.roots,
                    lpa=args.lpa,
                    lpa_signature=args.lpa_signature,
                    pa=args.pa,
                    lpa_chain=args.lpa_chain,
                    lpa_crls=args.lpa_crl,
                    version=args.version,
                )
            case "pdf":
                result = cmd_pdf(args.workdir)
            case "diagnose":
                result = cmd_diagnose(args.workdir, chain_files=args.chain, crl_files=args.crl)
            case "prepare":
                result = cmd_prepare(args.workdir, name=args.name, input_path=args.input)
            case "complete":
                result = cmd_complete(args.workdir, name=args.name)
            case "verify":
                result = cmd_verify(args.workdir, name=args.name, crl_files=args.crl)
            case "cleanup":
                result = cmd_cleanup(args.workdir)
            case _:  # pragma: no cover
                raise Refused("unknown command")
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - report the type and code only (no data dumps)
        from signport_engine.errors import ConfigurationError, EngineError
        from signport_engine.policies.icp_brasil.state import PolicyStateError

        code = getattr(exc, "code", None)
        # Engine messages are fixed texts without certificate or document data; others are not shown.
        detail = f": {exc}" if isinstance(exc, ConfigurationError | EngineError | PolicyStateError) else ""
        print(f"failed: {type(exc).__name__}{f' ({code})' if code else ''}{detail}", file=sys.stderr)
        if os.environ.get("SIGNPORT_INTEROP_TRACE") == "1":  # code locations only, never values
            import traceback

            print("".join(traceback.format_tb(exc.__traceback__)), file=sys.stderr)
        return 1
    _out(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
