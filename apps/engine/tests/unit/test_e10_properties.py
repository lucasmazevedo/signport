# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E10.4: property-based tests of input parsing and state (Hypothesis).

Routine profile "ci" (tests/conftest.py): 60 examples per property, derandomized (reproducible),
no example database. Longer campaigns: SIGNPORT_HYPOTHESIS_PROFILE=long. Every generated input
is synthetic and bounded (no strategy allocates more than a few hundred KiB)."""

import asyncio
import base64
import dataclasses
import datetime as dt
import hashlib
import json
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, assume, example, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule
from support.engine import engine_env, new_key, repository, service
from support.pdfs import synthetic_pdf
from support.pki import LabPki
from support.reports import pyhanko_signed, validation_env

from signport_engine.api import isolation
from signport_engine.api.app import parse_json
from signport_engine.api.errors import ApiError
from signport_engine.api.operations import b64, canonical_sha256
from signport_engine.api.storage import STORAGE_REF, SharedStorage, _segments  # pyright: ignore[reportPrivateUsage]
from signport_engine.crypto.envelope import AadContext, EnvelopeCipher, EnvelopeKind
from signport_engine.crypto.keys import Keyring, Purpose
from signport_engine.errors import EngineError, ErrorCode, StateIntegrityError
from signport_engine.ids import uuid7
from signport_engine.persistence.repository import IdempotencyRecord
from signport_engine.service import open_engine
from signport_engine.validation.service import open_validation
from signport_engine.validation.signatures import analyse_pdf

SLOW = settings(max_examples=25, suppress_health_check=[HealthCheck.too_slow])


def outcome(call: Callable[[], Any], *errors: type[BaseException]) -> tuple[BaseException | None, Any]:
    """(the expected exception raised, or None; the result otherwise)."""
    try:
        return None, call()
    except errors as exc:
        return exc, None


# ------------------------------------------------------------------ strict JSON (HTTP bodies)
scalars = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**63), max_value=2**63)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=40)  # Hypothesis text never contains lone surrogates (valid UTF-8)
)
values = st.recursive(
    scalars,
    lambda inner: st.lists(inner, max_size=5) | st.dictionaries(st.text(max_size=10), inner, max_size=5),
    max_leaves=30,
)
objects = st.dictionaries(st.text(max_size=10), values, max_size=6)


def rejected(raw: bytes) -> None:
    with pytest.raises(ApiError) as caught:
        parse_json(raw)
    assert caught.value.code == "VALIDATION_FAILED"


@given(objects)
def test_strict_json_accepts_every_well_formed_object(doc: dict[str, Any]) -> None:
    assert parse_json(json.dumps(doc).encode()) == doc
    assert parse_json(json.dumps(doc, ensure_ascii=False).encode()) == doc


@given(st.binary(max_size=512))
def test_arbitrary_bytes_never_escape_as_anything_but_validation_failed(raw: bytes) -> None:
    exc, doc = outcome(lambda: parse_json(raw), ApiError)
    assert isinstance(doc, dict) if exc is None else getattr(exc, "code", None) == "VALIDATION_FAILED"


@given(objects.filter(bool), st.data())
def test_a_duplicate_member_anywhere_at_the_top_level_is_refused(
    doc: dict[str, Any], data: st.DataObject
) -> None:
    key = data.draw(st.sampled_from(sorted(doc)))
    body = json.dumps(doc)
    rejected(("{" + json.dumps(key) + ":0," + body[1:]).encode())


@given(st.integers(min_value=0xD800, max_value=0xDFFF), st.booleans())
def test_escaped_lone_surrogates_are_refused(code: int, in_key: bool) -> None:
    escape = f"\\u{code:04x}"
    raw = f'{{"{escape}":1}}' if in_key else f'{{"a":["x","{escape}"]}}'
    rejected(raw.encode())


@given(st.integers(min_value=0x10000, max_value=0x10FFFF))
def test_escaped_surrogate_pairs_are_accepted(code: int) -> None:
    pair = json.dumps(chr(code))  # "\\udXXX\\udXXX"
    assert parse_json(f'{{"a":{pair}}}'.encode()) == {"a": chr(code)}


@given(st.integers(min_value=309, max_value=10**6), st.sampled_from(["1e", "-1e", "9.9e", "1E+"]))
def test_overflowing_numbers_are_refused(exponent: int, mantissa: str) -> None:
    rejected(f'{{"n":{mantissa}{exponent}}}'.encode())


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_tokens_are_refused(token: str) -> None:
    rejected(f'{{"n":{token}}}'.encode())


@given(st.integers(min_value=1000, max_value=200_000), st.sampled_from(["[", '{"a":']))
def test_deep_nesting_is_a_validation_failure_not_a_crash(depth: int, opener: str) -> None:
    rejected((opener * depth).encode())


@given(objects, objects)
def test_canonical_request_hash_ignores_member_order_only(a: dict[str, Any], b: dict[str, Any]) -> None:
    reordered = dict(reversed(list(a.items())))
    assert canonical_sha256(a) == canonical_sha256(reordered)
    if a != b:
        assert canonical_sha256(a) != canonical_sha256(b)


# ------------------------------------------------------------------ base64 and storage references
@given(st.binary(max_size=2048))
def test_base64_roundtrip(raw: bytes) -> None:
    assert b64(base64.b64encode(raw).decode()) == raw


@given(st.text(max_size=64))
def test_base64_garbage_is_a_validation_failure(text: str) -> None:
    exc, _ = outcome(lambda: b64(text), ApiError)
    assert exc is None or getattr(exc, "code", None) == "VALIDATION_FAILED"


ref_alphabet = st.sampled_from([*"abz09._-/", "..", "/", ".", "A", "%2e", "\\", "\x00", "~"])


@given(st.lists(ref_alphabet, max_size=40).map("".join) | st.text(max_size=80))
def test_storage_references_are_either_canonical_segments_or_refused(ref: str) -> None:
    exc, parts = outcome(lambda: _segments(ref), ApiError)
    if exc is not None:
        assert getattr(exc, "code", None) == "STORAGE_REF_INVALID"
        return
    assert STORAGE_REF.fullmatch(ref)
    assert "/".join(parts) == ref
    assert all(p and p not in {".", ".."} and not p.startswith(".") for p in parts)


@settings(suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.lists(ref_alphabet, max_size=30).map("".join) | st.text(max_size=60))
def test_reads_never_leave_the_storage_root(tmp_path: Path, ref: str) -> None:
    root = tmp_path / "root"
    (root / "documents").mkdir(parents=True, exist_ok=True)
    (root / "documents" / "a.pdf").write_bytes(b"inside")
    (tmp_path / "secret").write_bytes(b"OUTSIDE")
    exc, data = outcome(lambda: SharedStorage(root, max_bytes=1024).read(ref), ApiError)
    if exc is not None:
        assert getattr(exc, "code", None) in {
            "STORAGE_REF_INVALID",
            "PAYLOAD_TOO_LARGE",
            "SERVICE_UNAVAILABLE",
        }
        return
    assert data == b"inside"


# ------------------------------------------------------------------ PDF structure (offline analysis)
BASE_PDF = synthetic_pdf()


@st.composite
def mutated_pdfs(draw: st.DrawFn) -> bytes:
    data = bytearray(BASE_PDF)
    for _ in range(draw(st.integers(min_value=1, max_value=6))):
        kind = draw(st.sampled_from(["flip", "cut", "insert", "digit"]))
        pos = draw(st.integers(min_value=0, max_value=len(data) - 1))
        if kind == "flip":
            data[pos] ^= draw(st.integers(min_value=1, max_value=255))
        elif kind == "cut":
            del data[pos : pos + draw(st.integers(min_value=1, max_value=400))]
        elif kind == "insert":
            data[pos:pos] = draw(
                st.sampled_from([b"<<", b">>", b"[", b"]", b" 0 R", b"999999 0 R", b"/Pages"])
            )
        else:
            digits = [i for i, c in enumerate(data) if 48 <= c <= 57]
            data[draw(st.sampled_from(digits))] = draw(st.integers(min_value=48, max_value=57))
        if not data:
            break
    return bytes(data)


@SLOW
@given(mutated_pdfs())
def test_mutated_pdfs_are_analysed_or_refused_with_a_contract_code(pdf: bytes) -> None:
    exc, _ = outcome(lambda: analyse_pdf(pdf), EngineError)
    assert exc is None or getattr(exc, "code", None) in {
        ErrorCode.DOCUMENT_INVALID,
        ErrorCode.PAYLOAD_TOO_LARGE,
    }


@pytest.fixture(scope="module")
def signed(pki: LabPki) -> bytes:
    return pyhanko_signed(synthetic_pdf(), pki.signer, (pki.intermediate, pki.root), "Prop1")


@pytest.fixture(scope="module")
def validator(pki: LabPki, tmp_path_factory: pytest.TempPathFactory) -> Any:
    env = validation_env(tmp_path_factory.mktemp("props"), pki)
    engine = open_engine(env)
    return open_validation(env, engine)[0]


@SLOW
@given(st.data())
def test_altered_byte_range_or_contents_never_validates(
    signed: bytes, validator: Any, data: st.DataObject
) -> None:
    start = signed.rindex(b"/ByteRange")
    region = data.draw(st.sampled_from(["byterange", "contents", "covered"]))
    out = bytearray(signed)
    if region == "byterange":
        end = signed.index(b"]", start)
        digits = [i for i in range(start, end) if 48 <= out[i] <= 57]
        i = data.draw(st.sampled_from(digits))
        new = data.draw(st.integers(min_value=48, max_value=57))
        assume(out[i] != new)
        out[i] = new
    elif region == "contents":
        c = signed.rindex(b"/Contents <")
        i = data.draw(st.integers(min_value=c + 11, max_value=c + 11 + 2000))
        new = data.draw(st.sampled_from(b"0123456789abcdef"))
        assume(out[i] != new)
        out[i] = new
    else:  # a covered byte of the original document
        i = data.draw(st.integers(min_value=20, max_value=len(BASE_PDF) - 20))
        out[i] ^= 0x01
    pdf = bytes(out)
    digest = hashlib.sha256(pdf).hexdigest()
    exc, report = outcome(
        lambda: asyncio.run(validator.validate_pdf(pdf, expected_sha256=digest)), EngineError
    )
    if exc is not None:  # refused as a whole (contract codes only, never a 500)
        allowed = {ErrorCode.DOCUMENT_INVALID, ErrorCode.PAYLOAD_TOO_LARGE, ErrorCode.CERTIFICATE_INVALID}
        assert getattr(exc, "code", None) in allowed
        return
    assert report.decision.value != "valid"
    for sig in report.signatures:
        assert sig.decision.value != "valid"


# ------------------------------------------------------------------ certificates and CMS boundaries
@SLOW
@given(st.binary(max_size=3000))
def test_arbitrary_der_never_becomes_a_certificate(validator_certs: Any, raw: bytes) -> None:
    exc, _ = outcome(lambda: validator_certs.inspect(raw), EngineError)
    assert exc is None or getattr(exc, "code", None) in {
        ErrorCode.CERTIFICATE_INVALID,
        ErrorCode.PAYLOAD_TOO_LARGE,
    }


@SLOW
@given(st.integers(min_value=0, max_value=1500), st.integers(min_value=1, max_value=255))
# minimized regressions of the defect this property found (E10.4): a name byte cryptography
# accepts lazily but asn1crypto cannot decode used to answer SERVICE_UNAVAILABLE (503)
@example(pos=76, mask=128)
@example(pos=74, mask=63)
@example(pos=74, mask=1)
def test_a_flipped_certificate_byte_never_validates(
    pki: LabPki, validator_certs: Any, pos: int, mask: int
) -> None:
    der = bytearray(pki.signer.der)
    der[pos % len(der)] ^= mask
    chain = (pki.intermediate.der, pki.root.der)
    exc, out = outcome(lambda: asyncio.run(validator_certs.validate(bytes(der), chain)), EngineError)
    if exc is not None:
        assert getattr(exc, "code", None) is ErrorCode.CERTIFICATE_INVALID
        return
    assert out["decision"] != "valid" or bytes(der) == pki.signer.der


@pytest.fixture(scope="module")
def validator_certs(pki: LabPki, tmp_path_factory: pytest.TempPathFactory) -> Any:
    env = validation_env(tmp_path_factory.mktemp("certs"), pki)
    return open_validation(env, open_engine(env))[1]


# ------------------------------------------------------------------ state envelopes
INSTANCE = "01936f3c-0000-7000-8000-0000000000aa"


class _Counters:
    def __init__(self) -> None:
        self.n: dict[tuple[str, Purpose], int] = {}

    def reserve_nonce_block(self, key_id: str, purpose: Purpose, size: int) -> int:
        start = self.n.get((key_id, purpose), 0)
        self.n[(key_id, purpose)] = start + size
        return start


CIPHER = EnvelopeCipher(
    Keyring("k1", {"k1": base64.urlsafe_b64decode(new_key() + "=")}, instance_id=INSTANCE), _Counters()
)


@given(st.binary(max_size=4096), st.data())
def test_any_altered_envelope_byte_fails_authentication(plaintext: bytes, data: st.DataObject) -> None:
    aad = AadContext(INSTANCE, str(uuid7()), ("doc", "cert"))
    sealed = CIPHER.seal(EnvelopeKind.PREPARATION_STATE, plaintext, aad)
    assert CIPHER.open(EnvelopeKind.PREPARATION_STATE, sealed, aad) == plaintext
    i = data.draw(st.integers(min_value=0, max_value=len(sealed) - 1))
    mask = data.draw(st.integers(min_value=1, max_value=255))
    tampered = bytearray(sealed)
    tampered[i] ^= mask
    with pytest.raises(StateIntegrityError):
        CIPHER.open(EnvelopeKind.PREPARATION_STATE, bytes(tampered), aad)
    with pytest.raises(StateIntegrityError):  # another context never opens it
        CIPHER.open(
            EnvelopeKind.PREPARATION_STATE, sealed, AadContext(INSTANCE, str(uuid7()), ("doc", "cert"))
        )


# ------------------------------------------------------------------ worker IPC
json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=8), inner, max_size=4),
    max_leaves=20,
)


@given(st.dictionaries(st.text(max_size=8), json_values, max_size=6))
def test_ipc_frames_roundtrip_and_only_valid_results_pass(message: dict[str, Any]) -> None:
    frame = isolation.encode_frame(message)
    assert isolation.HEADER.unpack(frame[:4])[0] == len(frame) - 4
    assert isolation.decode_frame(frame[4:]) == message
    failure, _ = outcome(lambda: isolation._check_result(message), isolation.WorkerFailure)  # pyright: ignore[reportPrivateUsage]
    if failure is not None:
        assert getattr(failure, "kind", None) == "protocol"
        return
    assert message["type"] == "result"
    assert isinstance(message["ok"], bool)


@given(st.binary(max_size=300))
def test_ipc_decoder_refuses_garbage_without_crashing(raw: bytes) -> None:
    exc, doc = outcome(lambda: isolation.decode_frame(raw), ValueError, RecursionError)
    assert exc is not None or isinstance(doc, dict)


# ------------------------------------------------------------------ idempotency reservations (stateful)
NOW = dt.datetime(2026, 12, 8, 12, 0, tzinfo=dt.UTC)
KEYS = ["k-a", "k-b"]
REQUESTS = ["r-1", "r-2"]


class Reservations(RuleBasedStateMachine):
    """Model of E9-REV-03/E9-R2-02 against the real authenticated SQLite repository: a key's
    unresolved reservation never changes identity; retention only retires bound records; only
    the exact current record releases; takeover needs an expired lease."""

    def __init__(self) -> None:
        super().__init__()
        self._dir = tempfile.TemporaryDirectory()
        env = engine_env(Path(self._dir.name) / "engine")
        service(env, accept=False)
        self.repo = repository(env)
        self.model: dict[str, IdempotencyRecord] = {}
        self.history: dict[str, list[IdempotencyRecord]] = {k: [] for k in KEYS}
        self.retention = dt.timedelta(hours=1)

    def teardown(self) -> None:
        self._dir.cleanup()

    def _record(self, key: str, request: str, minutes: int, lease: int) -> IdempotencyRecord:
        created = NOW + dt.timedelta(minutes=minutes)
        return IdempotencyRecord(
            scope="s",
            key_sha256=hashlib.sha256(key.encode()).hexdigest(),
            request_sha256=hashlib.sha256(request.encode()).hexdigest(),
            resource_id=str(uuid7()),
            created_at=created,
            state="reserved",
            lease_until=created + dt.timedelta(seconds=lease),
        )

    @rule(key=st.sampled_from(KEYS), request=st.sampled_from(REQUESTS), minutes=st.integers(0, 300))
    def reserve(self, key: str, request: str, minutes: int) -> None:
        mine = self._record(key, request, minutes, 300)
        current, owned = self.repo.idempotency_reserve(mine, valid_after=mine.created_at - self.retention)
        before = self.model.get(key)
        if before is not None and before.state == "reserved":
            assert not owned  # E9-R2-02: never replaced, whatever its age
            assert current == before
        if owned:
            self.model[key] = mine
            self.history[key].append(mine)
        else:
            assert before is not None
            assert current == before

    @rule(key=st.sampled_from(KEYS), minutes=st.integers(0, 600))
    def take_over(self, key: str, minutes: int) -> None:
        current = self.model.get(key)
        if current is None:
            return
        now = NOW + dt.timedelta(minutes=minutes)
        taken = self.repo.idempotency_take_over(current, lease_until=now + dt.timedelta(minutes=5), now=now)
        if current.state != "reserved" or current.lease_until > now:
            assert taken is None
        else:
            assert taken is not None
            assert taken.resource_id == current.resource_id  # same identity
            self.model[key] = taken

    @rule(key=st.sampled_from(KEYS))
    def bind(self, key: str) -> None:
        current = self.model.get(key)
        if current is None:
            return
        self.repo.idempotency_mark_bound(current)
        self.model[key] = dataclasses.replace(current, state="bound")

    @rule(key=st.sampled_from(KEYS), stale=st.booleans())
    def release(self, key: str, stale: bool) -> None:
        current = self.model.get(key)
        if current is None:
            return
        older = [r for r in self.history[key] if r != current]
        target = older[-1] if stale and older else current
        self.repo.idempotency_release(target)
        if target == current and current.state == "reserved":
            del self.model[key]

    @rule(minutes=st.integers(0, 900))
    def purge(self, minutes: int) -> None:
        cutoff = NOW + dt.timedelta(minutes=minutes) - self.retention
        self.repo.idempotency_purge_due(created_before=cutoff, limit=100)
        for key, record in list(self.model.items()):
            if record.state == "bound" and record.created_at < cutoff:
                del self.model[key]

    @invariant()
    def matches_the_model(self) -> None:
        far = NOW - dt.timedelta(days=3650)
        for key in KEYS:
            stored = self.repo.idempotency_get("s", hashlib.sha256(key.encode()).hexdigest(), valid_after=far)
            assert stored == self.model.get(key)


Reservations.TestCase.settings = settings(
    max_examples=20, stateful_step_count=15, suppress_health_check=[HealthCheck.too_slow]
)
test_idempotency_reservation_state_machine = Reservations.TestCase


@pytest.mark.parametrize(
    ("offset", "digit", "escaped"),
    [
        (94, b"0", "AttributeError"),  # corrupted digest algorithm OID: pyHanko compute_digest defect
        (145, b"f", "InvalidVersion"),  # cryptography's InvalidVersion is not a ValueError
        (139, b"0", "ValueError"),  # embedded certificate asn1crypto cannot decode (context building)
    ],
)
def test_regression_corrupted_cms_never_escapes_as_an_unexpected_exception(
    signed: bytes, validator: Any, offset: int, digit: bytes, escaped: str
) -> None:
    """Minimized from the ByteRange/Contents property (pre-existing since E5): one hex digit of
    /Contents changed. Both used to escape validate_pdf raw (HTTP 500 through the API)."""
    out = bytearray(signed)
    start = signed.rindex(b"/Contents <") + len(b"/Contents <")
    assert out[start + offset] != digit[0]
    out[start + offset] = digit[0]
    pdf = bytes(out)
    digest = hashlib.sha256(pdf).hexdigest()
    exc, report = outcome(
        lambda: asyncio.run(validator.validate_pdf(pdf, expected_sha256=digest)), EngineError
    )
    if exc is None:
        assert getattr(report.decision, "value", None) != "valid", escaped
    else:
        assert getattr(exc, "code", None) in {ErrorCode.DOCUMENT_INVALID, ErrorCode.CERTIFICATE_INVALID}, (
            escaped
        )


def test_only_certificate_decoding_is_mapped_our_own_failures_stay_internal(
    signed: bytes, validator: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review M2: a TypeError in the Engine's own signature checks is never disguised as a
    client error (DOCUMENT_INVALID); it stays an unexpected failure (500 through the API)."""
    from signport_engine.validation import signatures

    def broken(*_a: Any, **_k: Any) -> Any:
        raise TypeError("a programming error in the Engine")

    monkeypatch.setattr(signatures.normative, "capture", broken)
    digest = hashlib.sha256(signed).hexdigest()
    with pytest.raises(TypeError):
        asyncio.run(validator.validate_pdf(signed, expected_sha256=digest))
