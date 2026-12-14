# SPDX-License-Identifier: AGPL-3.0-or-later
"""The HTTP process writes the Engine's own records with their content, so every one of them must
be a fixed message: no interpolation, no traceback, and only the listed fields as extras."""

import ast
from pathlib import Path

import signport_engine
from signport_engine.api.__main__ import (
    _JsonLines,  # pyright: ignore[reportPrivateUsage]
)

METHODS = {"debug", "info", "warning", "error", "critical", "exception", "log"}


def _is_logger(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return node.id == "log"
    return isinstance(node, ast.Call) and ast.unparse(node.func) == "logging.getLogger"


def test_every_engine_log_call_has_a_fixed_message_and_listed_fields() -> None:
    calls = 0
    for source in Path(signport_engine.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text())):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in METHODS
                and _is_logger(node.func.value)
            ):
                continue
            where = f"{source.name}:{node.lineno}"
            calls += 1
            assert node.func.attr not in {"exception", "log"}, where
            assert len(node.args) == 1, where
            message = node.args[0]
            assert isinstance(message, ast.Constant), where
            assert isinstance(message.value, str), where
            for keyword in node.keywords:
                assert keyword.arg == "extra", where
                assert isinstance(keyword.value, ast.Dict), where
                keys = {ast.literal_eval(k) for k in keyword.value.keys if k is not None}
                assert keys <= set(_JsonLines.FIELDS), where
    assert calls > 5  # the scan found the Engine's log calls
