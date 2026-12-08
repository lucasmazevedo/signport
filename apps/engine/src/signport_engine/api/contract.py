# SPDX-License-Identifier: AGPL-3.0-or-later
"""The P0 contracts at runtime (P1 E9): JSON Schema 2020-12 validators and the error registry,
read from ``packages/protocol`` (the canonical source, ADR-0007/ADR-0014), resolved locally by
``$id``: no network, no remote reference, no second hand-written copy.
"""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

from jsonschema import Draft202012Validator, ValidationError, validators
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

from signport_engine.errors import ConfigurationError

ENGINE_API = "https://signport.invalid/schemas/v1/engine/api.schema.json"
ERRORS = "https://signport.invalid/schemas/v1/errors.schema.json"
COMMON = "https://signport.invalid/schemas/v1/common.schema.json"
_MAX_DETAILS = 50


@lru_cache(maxsize=512)
def _ecma(pattern: str) -> re.Pattern[str]:
    r"""ECMA-262 (JSON Schema) ``$`` is the absolute end of input; Python's ``$`` also matches
    before a final newline, so ``"<uuid>\n"`` would pass ``^...$``. Anchor with ``\Z``."""
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + r"\Z"
    return re.compile(pattern)


def _pattern(validator: Any, pattern: str, instance: object, schema: Any) -> Iterator[ValidationError]:
    if validator.is_type(instance, "string") and _ecma(pattern).search(cast(str, instance)) is None:
        yield ValidationError("does not match the pattern")


P0Validator = validators.extend(Draft202012Validator, {"pattern": _pattern})


def _no_remote(uri: str) -> Resource[Any]:
    raise NoSuchResource(ref=uri)  # every schema is registered locally; nothing is ever fetched


@dataclass(frozen=True, slots=True)
class ErrorEntry:
    http_status: int
    retryable: bool


class Contract:
    def __init__(self, protocol_dir: Path) -> None:
        schemas = sorted((protocol_dir / "schemas").rglob("*.schema.json"))
        if not schemas:
            raise ConfigurationError("no P0 JSON Schemas found under ENGINE_PROTOCOL_DIR")
        resources: list[tuple[str, Resource[Any]]] = []
        try:
            for path in schemas:
                doc = json.loads(path.read_text(encoding="utf-8"))
                resources.append((doc["$id"], Resource.from_contents(doc)))
            registry_doc = json.loads((protocol_dir / "errors" / "registry.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError):
            raise ConfigurationError("the P0 contracts under ENGINE_PROTOCOL_DIR are unreadable") from None
        self._registry: Registry[Any] = Registry(retrieve=_no_remote).with_resources(resources)  # pyright: ignore[reportCallIssue]
        self._validators: dict[str, Any] = {}
        self.errors: dict[str, ErrorEntry] = {}
        for entry in cast(list[dict[str, Any]], registry_doc["errors"]):
            if "engine" in entry["surfaces"] and entry["http_status"] is not None:
                self.errors[entry["code"]] = ErrorEntry(int(entry["http_status"]), bool(entry["retryable"]))
        for name in ("CreatePreparationRequest", "Preparation", "HttpError"):  # fail closed early
            self.validator(name if name != "HttpError" else f"{ERRORS}#/$defs/HttpError")

    def validator(self, name_or_ref: str) -> Any:
        ref = name_or_ref if "#" in name_or_ref else f"{ENGINE_API}#/$defs/{name_or_ref}"
        validator = self._validators.get(ref)
        if validator is None:
            validator = P0Validator({"$ref": ref}, registry=self._registry)
            try:
                validator.check_schema(validator.schema)
                list(validator.iter_errors({}))  # resolves every reference now
            except Exception:  # noqa: BLE001
                raise ConfigurationError(f"P0 schema reference {ref!r} does not resolve") from None
            self._validators[ref] = validator
        return validator

    def problems(self, name_or_ref: str, instance: object) -> list[dict[str, str]]:
        """Sanitized violations: a JSON Pointer and the failing keyword, never the value."""
        out: list[dict[str, str]] = []
        for error in sorted(
            self.validator(name_or_ref).iter_errors(cast(Any, instance)),
            key=lambda e: [str(x) for x in e.path],
        ):
            pointer = "".join(f"/{str(p).replace('~', '~0').replace('/', '~1')}" for p in error.absolute_path)
            out.append({"pointer": pointer[:256], "reason": f"violates '{error.validator}'"})
            if len(out) >= _MAX_DETAILS:
                break
        return out

    def is_valid(self, name_or_ref: str, instance: object) -> bool:
        return self.validator(name_or_ref).is_valid(cast(Any, instance))
