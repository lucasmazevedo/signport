# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""What the interactive campaign of plan P2 D7 accepts from a person: certificate.json and pasted responses.

Run with the Engine's environment (apps/engine, uv). Synthetic certificate only.
"""

import base64
import datetime as dt
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent))

import p2_signing  # noqa: E402

HOLDER = "SYNTHETIC HOLDER NAME"


def certificate() -> dict:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOLDER)])
    now = dt.datetime.now(dt.UTC)
    der = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    )
    return {
        "certificateSha256": hashlib.sha256(der).hexdigest(),
        "certificateDerB64": base64.b64encode(der).decode(),
        "chainDerB64": [],
    }


class CampaignInputTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.exchange = Path(temporary.name)
        self.file = self.exchange / "certificate.json"
        self.certificate = certificate()

    def save(self, document: object, encoding: str = "utf-8") -> None:
        self.file.write_bytes(json.dumps(document).encode(encoding))

    def test_the_response_envelope_and_the_bare_result_are_accepted(self) -> None:
        for document, encoding in ((self.certificate, "utf-8"), ({"result": self.certificate}, "utf-8-sig")):
            self.save(document, encoding)
            self.assertEqual(p2_signing.certificate_from(self.file), self.certificate)

    def test_anything_else_is_explained_without_showing_the_content(self) -> None:
        good = self.certificate
        other = base64.b64encode(b"not a certificate").decode()
        cases = [
            b"", b"  \n", b"{", b"[]", b"null", b'"text"', b"\xff\xfe\x00", b"[" * 100_000, b" " * 300_000 + b"{}",
            json.dumps({"success": False, "error": {"code": "CERTIFICATE_NOT_FOUND"}}).encode(),
            json.dumps({**good, "certificateSha256": "0" * 64}).encode(),
            json.dumps({**good, "certificateDerB64": other}).encode(),
            json.dumps({**good, "certificateDerB64": "###"}).encode(),
            json.dumps({**good, "chainDerB64": "text"}).encode(),
            json.dumps({**good, "chainDerB64": [other]}).encode(),
            json.dumps({**good, "chainDerB64": [1]}).encode(),
        ]
        for content in cases:
            self.file.write_bytes(content)
            reason = p2_signing.certificate_from(self.file)
            self.assertIsInstance(reason, str, content[:40])
            self.assertIn("certificate.json", reason)
            for secret in (HOLDER, good["certificateSha256"], good["certificateDerB64"][:40]):
                self.assertNotIn(secret, reason)

    def test_the_campaign_waits_for_a_usable_file(self) -> None:
        steps = [b"", b"{", json.dumps(self.certificate).encode()]
        prompts: list[str] = []

        def ask(prompt: str) -> str:
            prompts.append(prompt)
            self.file.write_bytes(steps.pop(0))
            return ""

        self.assertEqual(p2_signing.await_certificate(self.exchange, ask), self.certificate)
        self.assertEqual(len(prompts), 3)
        self.assertIn("not there yet", prompts[0])

    def test_a_file_already_there_needs_no_answer(self) -> None:
        self.save(self.certificate)
        self.assertEqual(p2_signing.await_certificate(self.exchange, self.fail), self.certificate)

    def test_end_of_input_ends_the_wait(self) -> None:
        def ask(_: str) -> str:
            raise EOFError

        with self.assertRaises(EOFError):
            p2_signing.await_certificate(self.exchange, ask)

    def test_only_a_sign_response_line_is_taken(self) -> None:
        good = {"success": True, "result": {"signatureB64": "AA=="}}
        refused = {"success": False, "error": {"code": "CONSENT_DECLINED"}}
        for response in (good, refused):
            answers = ["", "half {", "[]", '{"success": true}', '{"success": "yes"}', json.dumps(response)][1:]
            self.assertEqual(p2_signing.pasted_response(lambda _, answers=answers: answers.pop(0)), response)
        self.assertEqual(p2_signing.pasted_response(lambda _: "  "), {})


if __name__ == "__main__":
    unittest.main()
