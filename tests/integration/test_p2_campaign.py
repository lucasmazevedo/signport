# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""What the interactive campaign of plan P2 D7 accepts from a person: certificate.json and pasted responses.

Run with the Engine's environment (apps/engine, uv). Synthetic certificate only.
"""

import base64
import contextlib
import datetime as dt
import hashlib
import io
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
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

    def hub(self, status: str = "consumed", ended: bool = False) -> mock.Mock:
        answers = {
            "authorize": {
                "authorization_id": "1", "attempt_id": "2", "signed_attributes_digest_b64": "AA==",
                "certificate_sha256": self.certificate["certificateSha256"], "jws": "a.b.c",
            },
            "revoke": {},
            "status": {"status": status},
        }
        hub = mock.Mock()
        hub.ask.side_effect = lambda op, **_: answers[op]
        hub.process.poll.return_value = 0 if ended else None
        return hub

    def test_a_signature_without_consumption_is_a_defect_and_completes_nothing(self) -> None:
        engine = mock.Mock()
        signed = {"success": True, "result": {"signatureB64": "AA=="}}
        for status, revoke in (("revoked", True), ("issued", False), ("consumed", True)):
            summary = p2_signing.campaign_round(
                engine, self.hub(status), self.certificate, lambda _: signed, self.exchange, revoke=revoke)
            self.assertEqual(summary["outcome"], "DEFECT_SIGNED_WITHOUT_CONSUMPTION", status)
        engine.call.assert_not_called()
        self.assertFalse((self.exchange / "signed").exists())

    def campaign(self, hub: mock.Mock, *answers: object) -> tuple[list[str], str]:
        """campaign() with no service started: what was written and whether the services were closed."""
        work = self.exchange / "work"
        work.mkdir(exist_ok=True)
        (work / "ca.pem").write_text("synthetic")
        self.save(self.certificate)
        closed: list[str] = []
        script = list(answers)

        @contextlib.contextmanager
        def services(*_: object):
            try:
                yield mock.Mock(pdf="sample.pdf"), hub, mock.Mock(consumes=lambda: 0)
            finally:
                closed.append("closed")

        def ask(_: str) -> str:
            answer = script.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        output = io.StringIO()
        with (mock.patch.object(p2_signing, "services", services), mock.patch.object(p2_signing, "setup", lambda *_: []),
              mock.patch("builtins.input", ask), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output)):
            p2_signing.campaign(work, self.exchange)
        self.assertEqual(closed, ["closed"])
        self.assertEqual(script, [])
        self.assertFalse((self.exchange / "command.json").exists())
        return closed, output.getvalue()

    def test_end_of_input_and_interrupt_close_the_campaign_wherever_they_happen(self) -> None:
        for stop in (EOFError(), KeyboardInterrupt()):
            for answers in ((stop,), ("", stop)):  # at the menu, and while a response is awaited
                _, output = self.campaign(self.hub(), *answers)
                self.assertIn("Campaign stopped", output)

    def test_only_the_menu_answers_start_a_round_and_a_failed_one_is_recorded(self) -> None:
        hub = self.hub()
        with mock.patch.object(p2_signing, "campaign_round", side_effect=RuntimeError("secret detail")) as round_:
            _, output = self.campaign(hub, "x", "quit", "", "q")
        self.assertEqual(round_.call_count, 1)
        [line] = (self.exchange / "summary.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(line)["outcome"], "ROUND_FAILED")
        self.assertNotIn("secret detail", line + output)

    def test_a_hub_that_ended_stops_the_campaign(self) -> None:
        _, output = self.campaign(self.hub(ended=True), "")
        self.assertIn("The Hub process ended", output)

    def test_a_hub_failure_names_the_stage_and_ends_the_campaign(self) -> None:
        hub = self.hub()
        hub.ask.side_effect = p2_signing.HubFailure(
            {"stage": "engine_preparation", "code": "refused", "engine_code": "CERTIFICATE_INVALID", "http_status": 422}, 1)
        # One answer only: no second round is offered on a Hub that failed.
        _, output = self.campaign(hub, "")
        self.assertIn("start the campaign again", output)
        self.assertEqual(hub.ask.call_count, 1)
        [line] = (self.exchange / "summary.jsonl").read_text().splitlines()
        record = json.loads(line)
        del record["at"]
        self.assertEqual(record, {
            "outcome": "ROUND_FAILED", "error": "HubFailure", "stage": "engine_preparation", "code": "refused",
            "engine_code": "CERTIFICATE_INVALID", "http_status": 422, "child_exit": 1, "consume_requests": 0,
        })

    def test_the_diagnosis_revokes_what_it_authorizes_and_writes_nothing(self) -> None:
        self.save(self.certificate)
        before = sorted(p.name for p in self.exchange.iterdir())
        hub = self.hub()
        engine = mock.Mock(pdf="sample.pdf")
        self.assertEqual(p2_signing.diagnose_certificate(engine, hub, self.certificate), {"diagnosis": "passed"})
        self.assertEqual([call.kwargs["op"] for call in hub.ask.call_args_list], ["authorize", "revoke"])
        hub.ask.side_effect = p2_signing.HubFailure({"stage": "certificate_inspection", "code": "engine_rejected"}, 1)
        self.assertEqual(
            p2_signing.diagnose_certificate(engine, hub, self.certificate),
            {"diagnosis": "failed", "stage": "certificate_inspection", "code": "engine_rejected", "child_exit": 1},
        )
        engine.call.assert_not_called()
        self.assertEqual(sorted(p.name for p in self.exchange.iterdir()), before)


SECRET = "SECRET-TOKEN-eyJhbGciOiJFUzI1NiJ9"


class HubChannelTest(unittest.TestCase):
    """The line protocol with the Hub process, against a stand-in that misbehaves."""

    def failure(self, script: str) -> p2_signing.HubFailure:
        hub = p2_signing.Lines([sys.executable, "-I", "-c", script])
        self.addCleanup(hub.process.stdout.close)
        with self.assertRaises(p2_signing.HubFailure) as raised:
            hub.ask(op="authorize")
        self.assertIsNotNone(hub.process.poll())
        self.assertNotIn(SECRET, str(raised.exception))
        return raised.exception

    def test_what_is_not_an_answer_is_reported_without_being_shown(self) -> None:
        for output in (f"\n   certificate refused: {SECRET}\n", f"Fatal error {SECRET}\n", f'"{SECRET}"\n', "[1]\n"):
            failure = self.failure(f"input(); import sys; sys.stdout.write({output!r})")
            self.assertEqual(failure.fields, {"stage": "channel", "code": "invalid_response", "child_exit": 0}, output)

    def test_a_process_that_ends_is_reported_with_its_status(self) -> None:
        for script in ("input(); raise SystemExit(3)", "raise SystemExit(3)"):
            failure = self.failure(script)
            self.assertEqual(failure.fields, {"stage": "channel", "code": "child_ended", "child_exit": 3})

    def test_only_controlled_words_of_a_failure_are_kept(self) -> None:
        reported = {
            "stage": "consent", "code": "conflict", "exception": "DomainRefused", "sqlstate": f"x {SECRET}",
            "engine_code": "", "http_status": SECRET, "message": SECRET,
        }
        failure = self.failure(f"input(); print({json.dumps({'failure': reported})!r}); raise SystemExit(1)")
        self.assertEqual(
            failure.fields, {"stage": "consent", "code": "conflict", "exception": "DomainRefused", "child_exit": 1})

    def test_a_connection_closed_before_the_handshake_reaches_nothing(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        work = Path(temporary.name)
        p2_signing.pki(work)
        wire = p2_signing.Wire()
        output = io.StringIO()
        with mock.patch.object(p2_signing, "TLS_PORT", 0), contextlib.redirect_stderr(output):
            server = p2_signing.serve_tls(work, wire)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            for _ in range(2):  # the proxy keeps serving after the first
                socket.create_connection(server.server_address, timeout=10).close()
            # A client that does not trust the authority is a different reason, not a mere probe.
            with (socket.create_connection(server.server_address, timeout=10) as raw,
                  self.assertRaises(ssl.SSLCertVerificationError)):
                ssl.create_default_context().wrap_socket(raw, server_hostname="localhost")
            deadline = time.monotonic() + 10
            while output.getvalue().count("the TLS handshake did not complete") < 3:
                self.assertLess(time.monotonic(), deadline, output.getvalue())
                time.sleep(0.01)
        self.assertIn("UNKNOWN_CA", output.getvalue())
        self.assertEqual(wire.requests, [])


def signed_without_chain(test: unittest.TestCase) -> tuple[bytes, bytes, dict, str, Path]:
    """One signature through a real Engine server process for a certificate with no chain and an unknown issuer,
    as in the campaign: the signed PDF, the certificate, the validation report, the process's stderr, a work
    directory."""
    temporary = tempfile.TemporaryDirectory()
    test.addCleanup(temporary.cleanup)
    work = Path(temporary.name)
    now = dt.datetime.now(dt.UTC)

    def named(value: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])

    authority = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = (
        x509.CertificateBuilder().subject_name(named("CANARYHOLDER:99999999999"))
        .issuer_name(named("CANARYISSUER")).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.KeyUsage(True, True, False, False, False, False, False, False, False), critical=True)
        .sign(authority, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    )
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    log = work / "engine.log"
    with mock.patch.object(p2_signing, "ENGINE_PORT", port), log.open("wb") as sink:
        engine = p2_signing.Engine(work, log=sink)
        try:
            pdf = engine.pdf.read_bytes()
            (engine.storage / "originals").mkdir()
            (engine.storage / "originals" / "canary.pdf").write_bytes(pdf)
            created = engine.call("/v1/pdf/preparations", {
                "document_version_id": str(uuid.uuid4()), "storage_ref": "originals/canary.pdf",
                "document_sha256": hashlib.sha256(pdf).hexdigest(),
                "certificate_der_b64": base64.b64encode(der).decode(), "chain_der_b64": [],
                "policy": "icpbr-pades-rb", "digest_algorithm": "SHA-256", "signature_algorithm": "RSA_PKCS1_V1_5",
                "expires_at": (now + dt.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            })
            signature = key.sign(
                base64.b64decode(created["signed_attributes_digest_b64"]), padding.PKCS1v15(),
                utils.Prehashed(hashes.SHA256()))
            issued = {
                "preparation_id": created["preparation_id"], "attempt_id": str(uuid.uuid4()),
                "signed_attributes_digest_b64": created["signed_attributes_digest_b64"],
                "certificate_sha256": created["certificate_sha256"],
            }
            artifact = p2_signing.complete(engine, issued, base64.b64encode(signature).decode(), der)
            report = p2_signing.validate(engine, issued, artifact)
            signed = (engine.storage / artifact["artifact_ref"]).read_bytes()
        finally:
            engine.process.terminate()
            engine.process.wait(timeout=60)
            engine.process.stdout.close()
    return signed, der, report, log.read_bytes().decode("utf-8", "replace"), work


class RealEngineTest(unittest.TestCase):
    """The campaign's Engine as a real server process, and the checks made on what it signs."""

    def test_a_certificate_whose_issuer_is_unknown_is_not_named_in_the_log(self) -> None:
        _, _, report, written, _ = signed_without_chain(self)
        [only] = report["signatures"]
        # The path could not be built: the case in which the library names the holder.
        self.assertEqual(only["checks"]["chain"]["status"], "indeterminate", only["checks"])
        for canary in ("CANARYHOLDER", "99999999999", "CANARYISSUER", "Traceback"):
            self.assertNotIn(canary, written)
        # The library did write that record: it is here without its content, so the absence above means something.
        self.assertIn("pyhanko.sign.validation.generic_cms third-party record, content withheld", written)

    def test_the_signature_alone_is_verified_without_claiming_a_path(self) -> None:
        signed, der, _, _, work = signed_without_chain(self)
        self.assertEqual(
            p2_signing.openssl_signature_only(signed, der, work / "good"), "verified; certificate path not checked")
        altered = bytearray(signed)
        altered[10] ^= 1  # inside the signed bytes, outside the signature
        self.assertEqual(p2_signing.openssl_signature_only(bytes(altered), der, work / "altered"), "not verified")
        self.assertEqual(
            p2_signing.openssl_signature_only(signed, b"another certificate", work / "other"),
            "verified for another certificate")
        timeout = subprocess.TimeoutExpired("openssl", 60)
        with mock.patch.object(p2_signing.subprocess, "run", side_effect=timeout):
            self.assertEqual(
                p2_signing.openssl_signature_only(signed, der, work / "slow"), "not run: TimeoutExpired")
        self.assertEqual(p2_signing.openssl_signature_only(b"not a PDF", der, work / "none"), "not run: ValueError")


if __name__ == "__main__":
    unittest.main()
