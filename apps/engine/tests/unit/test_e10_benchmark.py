# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E10.5: the P95 benchmark harness (tools/engine-research/bench/p95.py) is itself tested:
fixture size and determinism, quantile method, and a tiny end-to-end run of both modes. No
latency threshold is asserted (machine-dependent; the gate never depends on it)."""

import importlib.util
import io
import sys
from pathlib import Path
from types import ModuleType

import pytest

BENCH = Path(__file__).resolve().parents[4] / "tools" / "engine-research" / "bench" / "p95.py"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("signport_bench_p95", BENCH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_the_fixture_is_a_deterministic_two_megabyte_pdf() -> None:
    from pyhanko.pdf_utils.reader import PdfFileReader

    bench = load()
    pdf = bench.two_megabyte_pdf()
    assert 2 * 1024 * 1024 - 32 * 1024 <= len(pdf) <= 2 * 1024 * 1024 + 32 * 1024
    again = bench.two_megabyte_pdf()
    # seeded content: identical bytes up to the trailer's random file identifier (/ID)
    assert len(pdf) == len(again)
    assert pdf[: pdf.rindex(b"trailer")] == again[: again.rindex(b"trailer")]
    reader = PdfFileReader(io.BytesIO(pdf), strict=True)
    assert len(reader.root["/Pages"]["/Kids"]) == 1


def test_quantiles_use_linear_interpolation() -> None:
    bench = load()
    out = bench.summarize([i / 1000 for i in range(1, 101)])  # 1..100 ms
    assert out["n"] == 100
    assert (out["min_ms"], out["max_ms"], out["median_ms"]) == (1.0, 100.0, 50.5)
    assert out["p95_ms"] == pytest.approx(95.05, abs=0.06)  # rounded to 0.1 ms
    with pytest.raises(ValueError, match="two samples"):
        bench.summarize([0.1])


def test_a_tiny_run_of_both_modes_reports_every_measure(tmp_path: Path) -> None:
    bench = load()
    out = tmp_path / "result.json"
    assert bench.main(["--samples", "2", "--warmup", "0", "--out", str(out)]) == 0
    import json

    result = json.loads(out.read_text())
    env = result["environment"]
    assert env["pdf_bytes"] > 2_000_000
    assert env["samples"] == 2
    for mode in ("core", "http"):
        assert result[mode]["failures"] == 0
        for measure in ("prepare", "complete", "external_signing"):
            assert result[mode][measure]["n"] == 2
            assert result[mode][measure]["p95_ms"] >= result[mode][measure]["min_ms"]
    assert result["http"]["cold_startup_ms"] > 0
