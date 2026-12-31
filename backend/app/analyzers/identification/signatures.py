"""Signature analysis: header, footer, appended data and embedded file signatures."""

from __future__ import annotations

from app.analyzers.identification.entropy import shannon_entropy
from app.analyzers.identification.magic import detect_type, find_embedded_signatures
from app.core.schemas import (
    DetectedType,
    FooterHit,
    SignatureReport,
    TrailingData,
)


def _find_expected_end(data: bytes, signature_name: str) -> tuple[int | None, list[FooterHit]]:
    """Return the offset where the format's data ends according to its own structure."""
    footers: list[FooterHit] = []

    if signature_name == "PNG":
        index = data.rfind(b"IEND")
        if index != -1:
            end = index + 8  # "IEND" type + 4-byte CRC
            if end <= len(data):
                footers.append(FooterHit(name="IEND chunk", offset=index))
                return end, footers
        return None, footers

    if signature_name == "JPEG":
        index = data.rfind(b"\xff\xd9")
        if index != -1:
            footers.append(FooterHit(name="EOI marker (FF D9)", offset=index))
            return index + 2, footers
        return None, footers

    if signature_name == "GIF":
        index = data.rfind(b"\x3b")
        if index != -1:
            footers.append(FooterHit(name="Trailer (3B)", offset=index))
            return index + 1, footers
        return None, footers

    if signature_name == "ZIP":
        index = data.rfind(b"PK\x05\x06")
        if index != -1 and index + 22 <= len(data):
            comment_length = int.from_bytes(data[index + 20 : index + 22], "little")
            end = index + 22 + comment_length
            if end <= len(data):
                footers.append(FooterHit(name="End of central directory", offset=index))
                return end, footers
        return None, footers

    if signature_name in ("WAVE", "WEBP", "AVI"):
        if len(data) >= 12:
            riff_size = int.from_bytes(data[4:8], "little")
            end = 8 + riff_size
            if end <= len(data):
                footers.append(FooterHit(name="RIFF chunk size", offset=end))
                return end, footers
        return None, footers

    if signature_name == "BMP":
        if len(data) >= 6:
            bmp_size = int.from_bytes(data[2:6], "little")
            if 0 < bmp_size <= len(data):
                footers.append(FooterHit(name="BMP file size field", offset=bmp_size))
                return bmp_size, footers
        return None, footers

    return None, footers


def analyze_signatures(data: bytes, detected: DetectedType, max_embedded_hits: int = 32) -> SignatureReport:
    expected_end: int | None = None
    footers: list[FooterHit] = []
    if detected.matched_signature:
        expected_end, footers = _find_expected_end(data, detected.matched_signature)

    trailing: TrailingData | None = None
    if expected_end is not None and expected_end < len(data):
        chunk = data[expected_end:]
        trailing_type = detect_type(chunk)
        trailing = TrailingData(
            offset=expected_end,
            size_bytes=len(chunk),
            entropy=round(shannon_entropy(chunk), 4),
            detected_type=trailing_type.name if trailing_type.matched_signature else None,
            first_bytes_hex=chunk[:16].hex(),
        )

    embedded = find_embedded_signatures(data, limit=max_embedded_hits)
    # ZIP entry headers repeat the ZIP signature. They are part of the format, not embedded files.
    if detected.matched_signature == "ZIP":
        embedded = [hit for hit in embedded if hit.name != "ZIP"]

    return SignatureReport(
        expected_end_offset=expected_end,
        footers=footers,
        has_trailing_data=trailing is not None,
        trailing_data=trailing,
        embedded_signatures=embedded,
    )
