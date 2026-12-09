# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E10.5: measured P95 of preparation and completion for a ~2 MB synthetic PDF.

Development tool (never shipped, never part of the CI gate: latency depends on the machine).
Everything is synthetic: lab PKI, synthetic policy bundle, generated PDF, RSA PKCS#1 v1.5
"SignHash" done by this script with the lab key (the external signer's time is measured apart
and excluded from completion).

Modes:
- ``core``: the Engine services in this process (``PreparationService.prepare``/``complete``),
  persistent state and artifacts on the local filesystem; no HTTP, no worker processes;
- ``http``: the real ASGI application (in-process ASGI transport, no TCP) with the production
  architecture: one isolated worker process per operation (spawn + init included), JSON
  parsing, P0 validation, idempotency and the export of the artifact to the shared storage.

Methodology: ``--warmup`` unmeasured iterations, then ``--samples`` measured ones; each
iteration prepares a new preparation of the same document and completes it. Quantiles use
linear interpolation between closest ranks (``statistics.quantiles(method="inclusive")``).

Usage (from apps/engine): ``uv run python ../../tools/engine-research/bench/p95.py --out r.json``
"""

import argparse
import asyncio
import base64
import datetime as dt
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from io import BytesIO
from pathlib import Path
from typing import Any

ENGINE = Path(__file__).resolve().parents[3] / "apps" / "engine"
sys.path.insert(0, str(ENGINE / "tests"))

TARGET_BYTES = 2 * 1024 * 1024


def two_megabyte_pdf(target: int = TARGET_BYTES, seed: int = 2026) -> bytes:
    """A deterministic one-page synthetic PDF of about ``target`` bytes: the bulk is an
    incompressible (seeded pseudo-random) image XObject, so the size is real work for hashing,
    copying and encryption rather than compressible padding."""
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.generic import pdf_name
    from pyhanko.pdf_utils.writer import PdfFileWriter

    rng = random.Random(seed)
    side = 1
    while (side + 1) * (side + 1) * 3 < target - 4096:
        side += 1
    pixels = rng.randbytes(side * side * 3)
    writer = PdfFileWriter(stream_xrefs=False)
    image = writer.add_object(
        generic.StreamObject(
            {
                pdf_name("/Type"): pdf_name("/XObject"),
                pdf_name("/Subtype"): pdf_name("/Image"),
                pdf_name("/Width"): generic.NumberObject(side),
                pdf_name("/Height"): generic.NumberObject(side),
                pdf_name("/ColorSpace"): pdf_name("/DeviceRGB"),
                pdf_name("/BitsPerComponent"): generic.NumberObject(8),
            },
            stream_data=pixels,
        )
    )
    content = writer.add_object(generic.StreamObject(stream_data=b"q 500 0 0 500 50 300 cm /Im1 Do Q"))
    page = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject([generic.NumberObject(v) for v in (0, 0, 595, 842)]),
            pdf_name("/Contents"): content,
            pdf_name("/Resources"): generic.DictionaryObject(
                {pdf_name("/XObject"): generic.DictionaryObject({pdf_name("/Im1"): image})}
            ),
        }
    )
    writer.insert_page(page)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def summarize(values: Sequence[float]) -> dict[str, float | int]:
    """Milliseconds. P95 by linear interpolation (inclusive method); needs >= 2 samples."""
    if len(values) < 2:
        raise ValueError("at least two samples are needed for quantiles")
    ms = [v * 1000 for v in values]
    cuts = statistics.quantiles(ms, n=100, method="inclusive")
    return {
        "n": len(ms),
        "min_ms": round(min(ms), 1),
        "median_ms": round(statistics.median(ms), 1),
        "p95_ms": round(cuts[94], 1),
        "max_ms": round(max(ms), 1),
        "mean_ms": round(statistics.fmean(ms), 1),
    }


def _sign(key: Any, digest: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, utils

    return key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))


def _lab(directory: Path) -> tuple[Any, dict[str, str]]:
    from support import normative
    from support.engine import engine_env, service
    from support.pki import build_lab_pki

    from signport_engine.policies.icp_brasil import basis

    pki = build_lab_pki()
    synthetic = normative.build(pki, directory / "normative")
    basis._ACTIVE = synthetic.basis  # pyright: ignore[reportPrivateUsage]
    normative.ACTIVE = synthetic
    env = engine_env(directory / "engine")
    service(env)  # migrate and accept the synthetic LPA (operator maintenance)
    return pki, env


def _iterate(warmup: int, samples: int, step: Callable[[], tuple[float, float, float]]) -> dict[str, list[float]]:
    out: dict[str, list[float]] = {"prepare": [], "complete": [], "external_signing": []}
    failures = 0
    for i in range(warmup + samples):
        try:
            prepare, sign, complete = step()
        except Exception as exc:  # noqa: BLE001 - counted and reported, never hidden
            failures += 1
            print(f"iteration {i} failed: {type(exc).__name__}", file=sys.stderr)
            continue
        if i >= warmup:
            out["prepare"].append(prepare)
            out["external_signing"].append(sign)
            out["complete"].append(complete)
    out["failures"] = [float(failures)]
    return out


def bench_core(pdf: bytes, warmup: int, samples: int, directory: Path) -> dict[str, Any]:
    from signport_engine.service import open_engine

    pki, env = _lab(directory)
    engine = open_engine(env)
    sha = hashlib.sha256(pdf).hexdigest()

    def step() -> tuple[float, float, float]:
        t0 = time.perf_counter()
        view = asyncio.run(
            engine.prepare(
                pdf,
                document_version_id=str(uuid.uuid4()),
                expected_document_sha256=sha,
                certificate_der=pki.signer.der,
                chain_der=pki.chain_der,
                policy="icpbr-pades-rb",
            )
        )
        t1 = time.perf_counter()
        signature = _sign(pki.signer.key, base64.b64decode(view.to_p0()["signed_attributes_digest_b64"]))
        t2 = time.perf_counter()
        asyncio.run(
            engine.complete(
                view.record.preparation_id,
                attempt_id=str(uuid.uuid4()),
                signature=signature,
                signature_algorithm="RSA_PKCS1_V1_5",
                certificate_sha256=view.record.certificate_sha256,
            )
        )
        t3 = time.perf_counter()
        return t1 - t0, t2 - t1, t3 - t2

    return _report(_iterate(warmup, samples, step))


def bench_http(pdf: bytes, warmup: int, samples: int, directory: Path, extra: Mapping[str, str]) -> dict[str, Any]:
    from support.http import WORKER_COMMAND, b64, platform_gate, preparation_body
    from support.http import running as run_app

    pki, env = _lab(directory)
    storage = directory / "storage"
    storage.mkdir()
    env.update(
        {
            "ENGINE_PROFILE": "test",
            "ENGINE_SERVICE_TOKEN": "benchmark-token-" + uuid.uuid4().hex,
            "ENGINE_STORAGE_DIR": str(storage),
            "ENGINE_ISOLATION": "process",
            **extra,
        }
    )
    ref = "documents/benchmark/original.pdf"
    (storage / "documents" / "benchmark").mkdir(parents=True)
    (storage / ref).write_bytes(pdf)
    sha = hashlib.sha256(pdf).hexdigest()
    started = time.perf_counter()
    with platform_gate(), run_app(env) as engine:
        startup = time.perf_counter() - started  # lifespan: services + the worker probe

        def step() -> tuple[float, float, float]:
            t0 = time.perf_counter()
            prep = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha))
            t1 = time.perf_counter()
            if prep.status_code != 201:
                raise RuntimeError(f"prepare {prep.status_code}")
            body = prep.json()
            signature = _sign(pki.signer.key, base64.b64decode(body["signed_attributes_digest_b64"]))
            t2 = time.perf_counter()
            done = engine.post(
                f"/v1/pdf/preparations/{body['preparation_id']}/complete",
                {
                    "attempt_id": str(uuid.uuid4()),
                    "signature_b64": b64(signature),
                    "signature_algorithm": "RSA_PKCS1_V1_5",
                    "certificate_sha256": body["certificate_sha256"],
                },
            )
            t3 = time.perf_counter()
            if done.status_code != 200:
                raise RuntimeError(f"complete {done.status_code}")
            return t1 - t0, t2 - t1, t3 - t2

        report = _report(_iterate(warmup, samples, step))
        report["cold_startup_ms"] = round(startup * 1000, 1)
        return report


def _report(raw: dict[str, list[float]]) -> dict[str, Any]:
    return {
        "prepare": summarize(raw["prepare"]),
        "complete": summarize(raw["complete"]),
        "external_signing": summarize(raw["external_signing"]),
        "failures": int(raw["failures"][0]),
    }


def environment(pdf: bytes, args: argparse.Namespace) -> dict[str, Any]:
    def run(*cmd: str) -> str:
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False).stdout.strip()
        except OSError:
            return ""

    versions = {p: importlib.metadata.version(p) for p in ("signport-engine", "pyhanko", "cryptography", "fastapi")}
    return {
        "date": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": run("git", "-C", str(ENGINE), "rev-parse", "HEAD"),
        "tree_dirty": bool(run("git", "-C", str(ENGINE), "status", "--porcelain")),
        "os": platform.platform(),
        "machine": platform.machine(),
        "cpu": run("sysctl", "-n", "machdep.cpu.brand_string") or platform.processor(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "packages": versions,
        "pdf_bytes": len(pdf),
        "pdf_sha256": hashlib.sha256(pdf).hexdigest(),
        "warmup": args.warmup,
        "samples": args.samples,
        "storage": "local filesystem (temporary directory)",
        "revocation": "offline (ENGINE_REVOCATION_FETCH off; no network)",
        "quantiles": "statistics.quantiles(n=100, method='inclusive'), P95 = 95th cut",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--samples", type=int, default=40)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--modes", default="core,http")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.samples < 2 or args.warmup < 0:
        parser.error("--samples >= 2 and --warmup >= 0")
    pdf = two_megabyte_pdf()
    result: dict[str, Any] = {"environment": environment(pdf, args)}
    for mode in args.modes.split(","):
        with tempfile.TemporaryDirectory(prefix=f"signport-bench-{mode}-") as tmp:
            if mode == "core":
                result["core"] = bench_core(pdf, args.warmup, args.samples, Path(tmp))
            elif mode == "http":
                result["http"] = bench_http(pdf, args.warmup, args.samples, Path(tmp), {})
                result["http"]["isolation"] = "process (one worker per operation)"
            else:
                parser.error(f"unknown mode {mode}")
    text = json.dumps(result, indent=2)
    if args.out:
        args.out.write_text(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
