# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E9: end-to-end flow over the real ASGI application (synthetic PKI, real cryptography)."""

import hashlib
from pathlib import Path

from support.http import api, completion_body, preparation_body
from support.pdfs import synthetic_pdf
from support.pki import LabPki
from support.reports import assert_p0, p0_registry


def test_prepare_sign_complete_validate_over_http(tmp_path: Path, pki: LabPki) -> None:
    registry = p0_registry()
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        created = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha))
        assert created.status_code == 201, created.text
        prep = created.json()
        assert_p0(registry, "Preparation", prep)
        assert created.headers["x-correlation-id"]
        got = engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}")
        assert got.status_code == 200
        assert got.json() == prep
        done = engine.post(
            f"/v1/pdf/preparations/{prep['preparation_id']}/complete", completion_body(pki, prep)
        )
        assert done.status_code == 200, done.text
        result = done.json()
        assert_p0(registry, "CompletePreparationResponse", result)
        artifact = result["artifact"]
        exported = (engine.storage / artifact["artifact_ref"]).read_bytes()
        assert hashlib.sha256(exported).hexdigest() == artifact["sha256"]
        accepted = engine.post(
            "/v1/pdf/validations",
            {
                "artifact_ref": artifact["artifact_ref"],
                "expected_sha256": artifact["sha256"],
                "expected_policy": "icpbr-pades-rb",
            },
        )
        assert accepted.status_code == 202, accepted.text
        report = engine.get(f"/v1/pdf/validations/{accepted.json()['validation_id']}")
        assert report.status_code == 200
        body = report.json()
        assert_p0(registry, "ValidationReport", body)
        [signature] = body["signatures"]
        assert signature["checks"]["integrity"]["status"] == "passed"
        # offline (ENGINE_REVOCATION_FETCH off, no evidence channel in P0): never "passed"
        assert signature["checks"]["revocation"]["status"] == "indeterminate"
        assert body["decision"] == "indeterminate"
        for path, name in (("/v1/policies", "PolicyList"), ("/v1/capabilities", "Capabilities")):
            r = engine.get(path)
            assert r.status_code == 200, r.text
            assert_p0(registry, f"{name}", r.json())
        live = engine.raw("GET", "/health/live")
        ready = engine.raw("GET", "/health/ready")
        assert (live.status_code, live.json()) == (200, {"status": "ok"})
        assert ready.status_code == 200, ready.text
        assert ready.json()["status"] == "ready"
