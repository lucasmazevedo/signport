# Spike S4 (E7a, disposable): can the signed attributes of a CMS be classified against a pinned
# registry of ICP-Brasil PAdES policies, distinguishing each failure mode? Synthetic data only.
# The classifier only reads the attribute; it says nothing about the other policy rules.
import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from s3_adrb_generation import DL, internal_policy_hash, policy_attr  # noqa: E402

from asn1crypto import algos, cms, core  # noqa: E402
from pyhanko.sign.ades.cades_asn1 import SignaturePolicyId, SignaturePolicyIdentifier  # noqa: E402

SIG_POLICY_ID = "1.2.840.113549.1.9.16.2.15"


@dataclass(frozen=True)
class PinnedPolicy:
    oid: str
    version: str
    internal_hash: bytes  # from the PA artifact, never from the signature
    implemented: bool


def registry() -> dict[str, PinnedPolicy]:
    out: dict[str, PinnedPolicy] = {}
    for ver, oid, impl in [("1.0", "2.16.76.1.7.1.11.1", False), ("1.1", "2.16.76.1.7.1.11.1.1", False), ("1.3", "2.16.76.1.7.1.11.1.3", True)]:
        h, re_h = internal_policy_hash((DL / f"PA_PAdES_AD_RB_v{ver.replace('.', '_')}.der").read_bytes())
        assert h == re_h
        out[oid] = PinnedPolicy(oid, ver, h, impl)
    return out


KNOWN_OTHER = {"2.16.76.1.7.1.12.1.3": "AD-RT PAdES v1.3 (known, not supported)", "2.16.76.1.7.1.11.1.2": "AD-RB PAdES v1.2 (REVOKED 2025-07-23)"}


def classify(signed_attrs_der: bytes, reg: dict[str, PinnedPolicy], expected_oid: str | None) -> str:
    try:
        attrs = cms.CMSAttributes.load(signed_attrs_der, strict=True)
        types = [a["type"].dotted for a in attrs]
    except Exception:  # noqa: BLE001
        return "MALFORMED_SIGNED_ATTRIBUTES"
    occurrences = [a for a in attrs if a["type"].dotted == SIG_POLICY_ID]
    if not occurrences:
        return "POLICY_ABSENT"
    if len(occurrences) > 1:
        return "POLICY_ATTRIBUTE_DUPLICATED"
    values = occurrences[0]["values"]
    if len(values) != 1:
        return "POLICY_ATTRIBUTE_MULTIVALUED"
    try:
        raw = values[0].dump()
        parsed = SignaturePolicyIdentifier.load(raw, strict=True)
        spid = parsed.chosen
        if parsed.name != "signature_policy_id":
            return "POLICY_IMPLIED_NOT_ACCEPTED"
        oid = spid["sig_policy_id"].dotted
        alg = spid["sig_policy_hash"]["digest_algorithm"]
        digest = spid["sig_policy_hash"]["digest"].native
        _ = spid.native  # full parse
    except Exception:  # noqa: BLE001
        return "POLICY_ATTRIBUTE_MALFORMED"
    if expected_oid is not None and oid != expected_oid:
        return f"POLICY_UNEXPECTED (found {oid})"
    pol = reg.get(oid)
    if pol is None:
        return "POLICY_KNOWN_NOT_SUPPORTED: " + KNOWN_OTHER[oid] if oid in KNOWN_OTHER else f"POLICY_UNKNOWN ({oid})"
    if alg["algorithm"].dotted != "2.16.840.1.101.3.4.2.1":
        return "POLICY_HASH_ALGORITHM_INVALID"
    if alg.dump() != bytes.fromhex("300b0609608648016503040201"):  # raw check: asn1crypto reads NULL as None
        return "POLICY_HASH_ALGORITHM_PARAMETERS_PRESENT (recommendation, not a hard rule)"
    if digest != pol.internal_hash:
        lpa_hash = hashlib.sha256((DL / f"PA_PAdES_AD_RB_v{pol.version.replace('.', '_')}.der").read_bytes()).digest()
        return "POLICY_HASH_MISMATCH" + (" (LPA file hash used instead of internal hash)" if digest == lpa_hash else "")
    if not pol.implemented:
        return f"POLICY_RECOGNIZED_NOT_IMPLEMENTED (AD-RB v{pol.version})"
    if types.count(SIG_POLICY_ID) == 1:
        return f"POLICY_IDENTIFIER_MATCHES (AD-RB v{pol.version}) - attribute only, not conformance"
    return "UNREACHABLE"


def attrs_with(policy_values: list[core.Asn1Value] | None, *, duplicate: bool = False) -> bytes:
    base = [
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [b"\x11" * 32]}),
    ]
    if policy_values is not None:
        a = cms.CMSAttribute({"type": SIG_POLICY_ID, "values": policy_values})
        base.append(a)
        if duplicate:
            base.append(cms.CMSAttribute({"type": SIG_POLICY_ID, "values": policy_values}))
    return cms.CMSAttributes(base).dump()


def raw_policy(oid: str, digest: bytes, alg: str = "sha256", params: bool = False) -> core.Any:
    da = {"algorithm": alg, "parameters": None}
    if params:
        da["parameters"] = core.Null()
    sp = SignaturePolicyIdentifier({"signature_policy_id": SignaturePolicyId({"sig_policy_id": oid, "sig_policy_hash": algos.DigestInfo({"digest_algorithm": algos.DigestAlgorithm(da), "digest": digest})})})
    return core.Any.load(sp.dump())


def main() -> None:
    reg = registry()
    v13 = reg["2.16.76.1.7.1.11.1.3"]
    lpa_hash = hashlib.sha256((DL / "PA_PAdES_AD_RB_v1_3.der").read_bytes()).digest()
    cases = {
        "valid v1.3 (with spURI)": attrs_with([core.Any.load(policy_attr(v13.oid, v13.internal_hash).dump())]),
        "absent": attrs_with(None),
        "wrong OID (unknown)": attrs_with([raw_policy("2.16.76.1.7.1.99.1", v13.internal_hash)]),
        "wrong hash": attrs_with([raw_policy(v13.oid, b"\x00" * 32)]),
        "LPA file hash instead of internal": attrs_with([raw_policy(v13.oid, lpa_hash)]),
        "wrong hash algorithm (sha512)": attrs_with([raw_policy(v13.oid, hashlib.sha512(b"x").digest(), alg="sha512")]),
        "NULL parameters in hash AlgorithmIdentifier": attrs_with([raw_policy(v13.oid, v13.internal_hash, params=True)]),
        "duplicate attribute": attrs_with([raw_policy(v13.oid, v13.internal_hash)], duplicate=True),
        "two values in one attribute": attrs_with([raw_policy(v13.oid, v13.internal_hash), raw_policy(v13.oid, v13.internal_hash)]),
        "malformed ASN.1 value": attrs_with([core.Any.load(b"\x30\x03\x06\x01\x2a")]),
        "truncated attribute set": attrs_with([raw_policy(v13.oid, v13.internal_hash)])[:-5],
        "recognized, not implemented (AD-RB v1.1)": attrs_with([raw_policy(reg["2.16.76.1.7.1.11.1.1"].oid, reg["2.16.76.1.7.1.11.1.1"].internal_hash)]),
        "known other policy (AD-RT v1.3)": attrs_with([raw_policy("2.16.76.1.7.1.12.1.3", b"\x01" * 32)]),
        "revoked version (AD-RB v1.2)": attrs_with([raw_policy("2.16.76.1.7.1.11.1.2", b"\x02" * 32)]),
    }
    for name, der in cases.items():
        print(f"{name:45s} -> {classify(der, reg, None)}")
    print(f"{'valid v1.3 but expected v1.1':45s} -> {classify(cases['valid v1.3 (with spURI)'], reg, '2.16.76.1.7.1.11.1.1')}")


if __name__ == "__main__":
    main()
