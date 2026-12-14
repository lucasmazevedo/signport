# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Engine's own records are written with their content (``api/logs.py``), so every one of
them must be a fixed message: no interpolation, no traceback, and only the listed field names as
extras. This checks names and shapes, not the values put into those fields."""

import ast
from pathlib import Path

import pytest

import signport_engine
from signport_engine.api.logs import JsonLines

METHODS = {"debug", "info", "warning", "error", "critical", "exception", "log"}


def _is_get_logger(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and ast.unparse(node.func) == "logging.getLogger"


def _problem(call: ast.Call, method: str) -> str | None:
    if method in {"exception", "log"}:
        return f"{method}() is not allowed"
    message = call.args[0] if len(call.args) == 1 else None
    if not (isinstance(message, ast.Constant) and isinstance(message.value, str)):
        return "the message must be one string literal"
    for keyword in call.keywords:
        if keyword.arg != "extra" or not isinstance(keyword.value, ast.Dict):
            return "only a literal extra= is allowed"
        for key in keyword.value.keys:
            if not isinstance(key, ast.Constant) or key.value not in JsonLines.FIELDS:
                return "every extra key must be a listed field, without ** expansion"
    return None


def scan(source: str) -> tuple[int, list[str]]:
    """The number of log calls found and the ones that break the rule."""
    tree = ast.parse(source)
    loggers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_get_logger(node.value):
            loggers |= {ast.unparse(target) for target in node.targets}
    calls, problems = 0, []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        owner = node.func.value
        if node.func.attr in METHODS and (ast.unparse(owner) in loggers or _is_get_logger(owner)):
            calls += 1
            if problem := _problem(node, node.func.attr):
                problems.append(f"line {node.lineno}: {problem}")
    return calls, problems


def test_every_engine_log_call_has_a_fixed_message_and_listed_fields() -> None:
    total = 0
    for source in Path(signport_engine.__file__).parent.rglob("*.py"):
        calls, problems = scan(source.read_text())
        total += calls
        assert problems == [], source.name
    assert total > 5  # the scan found the Engine's log calls


@pytest.mark.parametrize(
    "call",
    [
        'log.error("x %s", value)',
        'log.error(f"x {value}")',
        'log.exception("x")',
        'log.error("x", exc_info=True)',
        'log.error("x", extra={"subject": value})',
        'log.error("x", extra={"status": 1, **value})',
        'log.error("x", extra=value)',
        'other.error("x %s", value)',
        'self._log.error("x %s", value)',
        'logging.getLogger("signport_engine.x").error("x %s", value)',
    ],
)
def test_the_scan_reports_each_way_around_the_rule(call: str) -> None:
    source = (
        'log = logging.getLogger("a")\n'
        'other = logging.getLogger("b")\n'
        'self._log = logging.getLogger("c")\n' + call
    )
    assert scan(source)[1] != []
