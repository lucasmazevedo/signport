# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E10.4 §16: synthetic adversarial PDFs through the HTTP API with REAL isolated workers.

Every case must end in a contract answer (never 500, never a false success), within the
operation deadline, and the Engine must keep serving afterwards. The large object graph
demonstrates containment of a document whose real parsing cost exceeds the worker's memory
budget before any structural limit can be checked (measured uncontained: ~2.7 s CPU and
~800 MiB resident for 800,000 objects on the development host)."""

import hashlib
import time
from collections.abc import Generator
from pathlib import Path

import pytest
from support import pathological as P
from support.http import Api, api, preparation_body
from support.pdfs import synthetic_pdf
from support.pki import LabPki
from support.reports import pyhanko_signed

PREPARATIONS = "/v1/pdf/preparations"
LIMITS = {
    "ENGINE_ISOLATION": "process",
    "ENGINE_VALIDATION_TIMEOUT_SECONDS": "5",
    "ENGINE_OPERATION_DEADLINE_SECONDS": "20",
    "ENGINE_WORKER_CPU_SECONDS": "10",
    "ENGINE_WORKER_MAX_RSS_MB": "384",
    "ENGINE_MAX_PDF_BYTES": str(100 * 1024 * 1024),
}
PREPARATION_REFUSALS = {"DOCUMENT_INVALID", "PAYLOAD_TOO_LARGE"}
VALIDATION_REFUSALS = {"DOCUMENT_INVALID", "PAYLOAD_TOO_LARGE"}


@pytest.fixture
def engine(tmp_path: Path) -> Generator[Api]:
    # function scope: the synthetic normative environment is installed per test (conftest)
    with api(tmp_path, **LIMITS) as running:  # pyright: ignore[reportArgumentType]
        yield running


def healthy(engine: Api, pki: LabPki) -> None:
    ref, sha = engine.store(synthetic_pdf())
    ok = engine.post(PREPARATIONS, preparation_body(pki, ref, sha))
    assert ok.status_code == 201, ok.text
    runtime = engine.runtime()
    assert runtime.isolation is not None
    assert runtime.isolation.live() == 0


def submit(engine: Api, pki: LabPki, pdf: bytes) -> tuple[tuple[int, str], tuple[int, str], float]:
    ref, sha = engine.store(pdf)
    started = time.monotonic()
    prep = engine.post(PREPARATIONS, preparation_body(pki, ref, sha))
    val = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
    elapsed = time.monotonic() - started
    prep_code = prep.json().get("code", "") if prep.status_code >= 400 else ""
    val_code = val.json().get("code", "") if val.status_code >= 400 else ""
    if val.status_code == 202:
        report = engine.get(f"/v1/pdf/validations/{val.json()['validation_id']}").json()
        val_code = f"report:{report['status']}:{report.get('decision')}"
    return (prep.status_code, prep_code), (val.status_code, val_code), elapsed


@pytest.mark.parametrize("case", sorted(P.CORPUS))
def test_adversarial_documents_end_in_a_contract_answer(engine: Api, pki: LabPki, case: str) -> None:
    (prep_status, prep_code), (val_status, val_code), elapsed = submit(engine, pki, P.CORPUS[case]())
    assert prep_status == 422 or prep_status == 413, (case, prep_status, prep_code)
    assert prep_code in PREPARATION_REFUSALS
    if val_status == 202:  # a report: it may never approve a broken document
        assert not val_code.endswith(":valid"), (case, val_code)
    else:
        assert val_code in VALIDATION_REFUSALS, (case, val_status, val_code)
    assert elapsed < 40  # two operations, each within its 20 s deadline
    healthy(engine, pki)


def test_an_altered_byte_range_never_validates(engine: Api, pki: LabPki) -> None:
    signed = pyhanko_signed(synthetic_pdf(), pki.signer, (pki.intermediate, pki.root), "Sig1")
    (prep_status, prep_code), (val_status, val_code), _ = submit(engine, pki, P.invalid_byte_range(signed))
    assert (prep_status, prep_code) in {(422, "DOCUMENT_INVALID"), (413, "PAYLOAD_TOO_LARGE")}
    assert val_status in (202, 413, 422)
    assert not val_code.endswith(":valid")
    healthy(engine, pki)


def test_a_document_whose_parsing_exceeds_the_memory_budget_is_contained(
    engine: Api, pki: LabPki, caplog: pytest.LogCaptureFixture
) -> None:
    """800,000 objects (~78 MiB, within ENGINE_MAX_PDF_BYTES here): loading its cross-reference
    table alone needs more memory than the worker's 384 MiB budget. The worker is killed, the
    answer is the operation's limit code, and the next request is served normally."""
    pdf = P.large_object_graph(800_000)
    ref, sha = engine.store(pdf)
    started = time.monotonic()
    r = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
    elapsed = time.monotonic() - started
    assert r.status_code == 422, r.text
    assert r.json()["code"] == "DOCUMENT_INVALID"
    assert elapsed < 20
    assert hashlib.sha256(pdf).hexdigest() == sha
    kinds = [
        getattr(r, "error_type", "") for r in caplog.records if r.getMessage() == "isolated worker failed"
    ]
    assert kinds
    assert kinds[-1] in {"worker-memory", "worker-cpu"}  # killed by a limit, not crashed
    healthy(engine, pki)


def test_the_corpus_is_synthetic_and_bounded() -> None:
    for name, build in P.CORPUS.items():
        pdf = build()
        assert pdf.startswith(b"%PDF-"), name
        assert len(pdf) < 8 * 1024 * 1024, name
