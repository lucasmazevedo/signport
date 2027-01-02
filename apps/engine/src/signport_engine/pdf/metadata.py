# SPDX-License-Identifier: AGPL-3.0-or-later
"""The document's XMP metadata: untrusted XML, read as little as possible.

pyHanko reads it with lxml (libxml2, native code) at two moments: when it writes an incremental
update, to refresh the modification date, and when it judges the changes after a signature, to check
that both versions are well-formed. Neither is needed for a signature, so:

- ``SigningWriter`` leaves the document's metadata as it is. The Engine adds a signature, not an
  edit of the document's description, and the original bytes are preserved anyway.
- ``DIFF_POLICY`` is pyHanko's default policy, except that metadata that is the same object in both
  revisions is not read: it was not changed, even when it is not well-formed. Metadata that did
  change is read under pyHanko's rule, and never when it carries a document type declaration, which
  XMP has no use for.
"""

from collections.abc import Iterable

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.decode_limits import DecodePurpose
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import HistoricalResolver
from pyhanko.sign.diff_analysis import (
    DEFAULT_DIFF_POLICY,
    MetadataUpdateRule,
    ModificationLevel,
    StandardDiffPolicy,
    SuspiciousModification,
)
from pyhanko.sign.diff_analysis.rules_api import QualifiedWhitelistRule, ReferenceUpdate


class SigningWriter(IncrementalPdfFileWriter):
    """An incremental update that does not read or rewrite the document's metadata."""

    def _update_meta(self) -> None:
        pass


def _stream(resolver: HistoricalResolver) -> generic.StreamObject | None:
    if "/Metadata" not in resolver.root:
        return None
    # through the reference, as pyHanko's rule does: a direct value is an error, as there
    stream = resolver.root.get_value_as_reference("/Metadata").get_object()
    return stream if isinstance(stream, generic.StreamObject) else None


def _unchanged(old: generic.StreamObject, new: generic.StreamObject) -> bool:
    """The whole object: a stream with another dictionary was rewritten, whatever its content."""
    return dict(old) == dict(new) and old.encoded_data == new.encoded_data


class UnreadMetadataRule(MetadataUpdateRule):
    """pyHanko's rule, without reading metadata that did not change."""

    def apply(self, old: HistoricalResolver, new: HistoricalResolver) -> Iterable[ReferenceUpdate]:
        try:
            before, after = _stream(old), _stream(new)
            if before is not None and after is not None and _unchanged(before, after):
                yield from MetadataUpdateRule(check_xml_syntax=False).apply(old, new)
                return
            contents = [s.read_data(DecodePurpose.XMP_METADATA) for s in (before, after) if s is not None]
        except SuspiciousModification:
            raise
        except Exception as exc:
            raise SuspiciousModification("/Metadata could not be decoded") from exc
        # without the zero bytes, so that UTF-16 and UTF-32 are seen too
        if any(b"<!DOCTYPE" in content.replace(b"\0", b"") for content in contents):
            raise SuspiciousModification("/Metadata carries a document type declaration")
        yield from super().apply(old, new)


def _policy() -> StandardDiffPolicy:
    default = DEFAULT_DIFF_POLICY
    ours = UnreadMetadataRule().as_qualified(ModificationLevel.LTA_UPDATES)
    rules: list[QualifiedWhitelistRule] = [
        ours if isinstance(getattr(rule, "rule", None), MetadataUpdateRule) else rule
        for rule in default.global_rules
    ]
    if rules.count(ours) != 1:  # another pyHanko: its default policy must be read again
        raise RuntimeError("pyHanko's default policy has no single metadata rule")
    return StandardDiffPolicy(
        global_rules=rules,
        form_rule=default.form_rule,
        reject_object_freeing=default.reject_object_freeing,
        ignore_orphaned_objects=default.ignore_orphaned_objects,
        ignore_identical_objects=default.ignore_identical_objects,
    )


DIFF_POLICY = _policy()
