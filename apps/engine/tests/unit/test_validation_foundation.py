# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5a: factory configuration, combination rules and source hygiene."""

import ast
import datetime as dt
from pathlib import Path

import pytest
from conftest import ENGINE_ROOT
from pyhanko_certvalidator.policy_decl import RevocationCheckingRule
from support.pki import LabPki
from support.revocation import no_network, trust_store

from signport_engine.validation import checks as C
from signport_engine.validation.certificate import LibraryOutcome, combine_revocation
from signport_engine.validation.checks import Check, CheckStatus, Decision, decide
from signport_engine.validation.context import build_validation_context
from signport_engine.validation.evidence import Status
from signport_engine.validation.policy import STRICT_REVOCATION, RevocationEvidence

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network
SRC = ENGINE_ROOT / "src" / "signport_engine"


def test_factory_builds_an_explicit_offline_strict_context(tmp_path: Path, pki: LabPki) -> None:
    trust = trust_store(tmp_path, [pki.root])
    moment = dt.datetime(2026, 11, 30, 12, tzinfo=dt.UTC)
    ctx = build_validation_context(trust=trust, evidence=RevocationEvidence(), other_certs=[], moment=moment)
    assert ctx.fetching_allowed is False
    assert ctx.moment == moment
    policy = ctx.revinfo_policy.revocation_checking_policy
    assert policy.ee_certificate_rule is RevocationCheckingRule.CRL_OR_OCSP_REQUIRED
    assert policy.intermediate_ca_cert_rule is RevocationCheckingRule.CRL_OR_OCSP_REQUIRED
    assert ctx.revinfo_policy is STRICT_REVOCATION
    assert ctx.crls == [] and ctx.ocsps == []  # noqa: PT018 - both are lists, never None


def test_factory_requires_trust_store_and_aware_instant(tmp_path: Path, pki: LabPki) -> None:
    trust = trust_store(tmp_path, [pki.root])
    with pytest.raises(TypeError):
        build_validation_context(
            trust=None,  # type: ignore[arg-type]
            evidence=RevocationEvidence(),
            other_certs=[],
            moment=dt.datetime.now(dt.UTC),
        )
    with pytest.raises(ValueError, match="timezone-aware"):
        build_validation_context(
            trust=trust, evidence=RevocationEvidence(), other_certs=[], moment=dt.datetime(2026, 1, 1)
        )


LIBRARY_OUTCOMES = list(LibraryOutcome)
EVIDENCE = list(Status)


@pytest.mark.parametrize("library", LIBRARY_OUTCOMES)
@pytest.mark.parametrize("evidence", EVIDENCE)
def test_revocation_combination_never_promotes(library: LibraryOutcome, evidence: Status) -> None:
    check = combine_revocation(library, evidence)
    if evidence is Status.REVOKED:  # proven permanent revocation
        assert check == Check.failed(C.REVOKED)
    elif evidence is Status.SUSPENDED:  # proven applicable hold: failed, never reported as permanent
        assert check == Check.failed(C.CERTIFICATE_ON_HOLD)
    elif library is LibraryOutcome.REVOKED:  # never promoted, and never presented as proven
        assert check == Check.failed(C.REVOCATION_REJECTED_BY_LIBRARY)
    elif check.status is CheckStatus.PASSED:
        # passed only when the library validated the path AND the evidence is good
        assert library in (LibraryOutcome.OK, LibraryOutcome.KEY_USAGE)
        assert evidence is Status.GOOD
    else:
        assert check.status is CheckStatus.INDETERMINATE
    codes = {
        Status.INVALID: C.REVOCATION_EVIDENCE_INVALID,  # invalid never proves revocation
        Status.NOT_CURRENT: C.REVOCATION_EVIDENCE_NOT_CURRENT,  # currency differs from authenticity
        Status.UNAVAILABLE: C.REVOCATION_SOURCE_UNAVAILABLE,
        Status.CONFLICT: C.REVOCATION_EVIDENCE_CONFLICT,
    }
    if evidence in codes and library is not LibraryOutcome.REVOKED:
        assert check == Check.indeterminate(codes[evidence])


def test_decision_rule() -> None:
    p, f, i, n = (
        Check.passed(),
        Check.failed("X"),
        Check.indeterminate("Y"),
        Check(CheckStatus.NOT_APPLICABLE),
    )
    assert decide([p, n]) is Decision.VALID
    assert decide([p, i]) is Decision.INDETERMINATE
    assert decide([i, f]) is Decision.INVALID
    assert decide([]) is Decision.INDETERMINATE
    assert decide([n]) is Decision.INDETERMINATE
    with pytest.raises(ValueError, match="code"):
        Check(CheckStatus.FAILED, "lower-case")
    with pytest.raises(ValueError, match="passed"):
        Check(CheckStatus.PASSED, "X")


# ------------------------------------------------------------------ hygiene (AST over src)


def _calls(tree: ast.AST) -> list[tuple[str, ast.Call]]:
    out: list[tuple[str, ast.Call]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
            out.append((name, node))
    return out


def test_validation_context_is_created_only_by_the_factory() -> None:
    for path in SRC.rglob("*.py"):
        for name, call in _calls(ast.parse(path.read_text())):
            if name == "ValidationContext":
                assert path == SRC / "validation" / "context.py", path
                kwargs = {k.arg for k in call.keywords}
                assert {
                    "trust_roots",
                    "revinfo_policy",
                    "crls",
                    "ocsps",
                    "moment",
                    "allow_fetching",
                } <= kwargs
                assert not kwargs & {"extra_trust_roots", "revocation_mode", "fetcher_backend"}
                # E5c: fetching only together with the guarded fetchers, never otherwise
                allow = next(k.value for k in call.keywords if k.arg == "allow_fetching")
                assert ast.unparse(allow) == "fetchers is not None"
                fetchers = next(k.value for k in call.keywords if k.arg == "fetchers")
                assert ast.unparse(fetchers) == "fetchers.fetchers() if fetchers is not None else None"
                moment = next(k.value for k in call.keywords if k.arg == "moment")
                assert ast.unparse(moment) == "None if fetchers is not None else moment"


def test_no_forbidden_validation_shortcuts_in_src() -> None:
    forbidden = (
        "revocation_mode",
        "extra_trust_roots",
        "fetcher_backend",
        "_system_trust_roots",
        "certifi",
        "CHECK_IF_DECLARED",
        "NO_CHECK",
        "requests",
    )
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text())
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        names |= {k.arg for n in ast.walk(tree) if isinstance(n, ast.Call) for k in n.keywords if k.arg}
        imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imports |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not names & set(forbidden), (path, names & set(forbidden))
        network = {"certifi", "requests", "httpx", "aiohttp", "socket", "urllib", "http", "ssl"}
        if path.is_relative_to(SRC / "network"):  # E5c: the only package allowed to open sockets
            allowed = {"aiohttp", "socket", "ssl", "urllib"}
        elif path == SRC / "service.py":  # gethostname() for lease owners
            allowed = {"socket"}
        elif (
            path == SRC / "validation" / "service.py" or path == SRC / "api" / "__main__.py"
        ):  # TLS context type for test overrides only
            allowed = {"ssl"}
        else:
            allowed = set()
        assert not any(i.split(".")[0] in network - allowed for i in imports), path


def test_no_network_modules_or_requests_installed() -> None:
    import importlib.util

    assert importlib.util.find_spec("requests") is None  # certvalidator's requests fetchers cannot load
