"""Extraction of readable ASCII and UTF-16LE strings."""

from __future__ import annotations

import re

from app.core.schemas import StringItem, StringsReport

_PRINTABLE_CLASS = rb"[\x20-\x7e]"


def extract_strings(
    data: bytes,
    min_length: int = 4,
    max_strings: int = 200,
    max_length: int = 256,
) -> StringsReport:
    """Extract printable ASCII and UTF-16LE strings with their byte offsets."""
    if min_length <= 0:
        raise ValueError("min_length must be positive")

    candidates: list[StringItem] = []

    ascii_pattern = re.compile(_PRINTABLE_CLASS + rb"{%d,}" % min_length)
    for match in ascii_pattern.finditer(data):
        value = _clip(match.group().decode("ascii"), max_length)
        candidates.append(StringItem(offset=match.start(), encoding="ascii", value=value))

    utf16_pattern = re.compile(rb"(?:" + _PRINTABLE_CLASS + rb"\x00){%d,}" % min_length)
    for match in utf16_pattern.finditer(data):
        value = _clip(match.group().decode("utf-16le"), max_length)
        candidates.append(StringItem(offset=match.start(), encoding="utf-16le", value=value))

    total = len(candidates)
    candidates.sort(key=lambda item: (item.offset, item.encoding))
    items = candidates[:max_strings]
    return StringsReport(
        total_found=total,
        returned=len(items),
        truncated=total > len(items),
        items=items,
    )


def _clip(value: str, max_length: int) -> str:
    if max_length > 0 and len(value) > max_length:
        return value[:max_length]
    return value
