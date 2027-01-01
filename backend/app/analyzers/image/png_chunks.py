"""PNG chunk parser and PNG text metadata reader (stdlib only)."""

from __future__ import annotations

import zlib

from app.core.schemas import ImageChunk, ImageTextEntry

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _decode_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _inflate(raw: bytes, limit: int) -> bytes:
    """Decompress zlib data and stop at the limit to avoid memory abuse."""
    try:
        decompressor = zlib.decompressobj()
        return decompressor.decompress(raw, limit)
    except zlib.error:
        return b""


def _read_text_chunk(
    tag: str,
    payload: bytes,
    max_value_length: int,
) -> ImageTextEntry | None:
    if tag == "tEXt":
        key_raw, sep, value_raw = payload.partition(b"\x00")
        if not sep:
            return None
        value = _decode_text(value_raw)
    elif tag == "zTXt":
        key_raw, sep, rest = payload.partition(b"\x00")
        if not sep or len(rest) < 1:
            return None
        # rest[0] is the compression method (0 = zlib).
        value = _decode_text(_inflate(rest[1:], max_value_length * 4))
    else:  # iTXt
        key_raw, sep, rest = payload.partition(b"\x00")
        if not sep or len(rest) < 2:
            return None
        compressed = rest[0] == 1
        _lang, sep_lang, rest = rest[2:].partition(b"\x00")
        _translated, sep_tr, value_raw = rest.partition(b"\x00")
        if not sep_lang or not sep_tr:
            return None
        if compressed:
            value_raw = _inflate(value_raw, max_value_length * 4)
        value = _decode_text(value_raw)

    return ImageTextEntry(
        key=_decode_text(key_raw)[:128],
        value=value[:max_value_length],
        source="png_text",
    )


def parse_png_chunks(
    data: bytes,
    max_chunks: int = 4096,
    max_text_entries: int = 64,
    max_value_length: int = 512,
) -> tuple[list[ImageChunk], list[ImageTextEntry]]:
    """Return the chunk map and text entries of a PNG file. Invalid layouts stop safely."""
    chunks: list[ImageChunk] = []
    texts: list[ImageTextEntry] = []
    if not data.startswith(PNG_MAGIC):
        return chunks, texts

    offset = len(PNG_MAGIC)
    while offset + 12 <= len(data) and len(chunks) < max_chunks:
        length = int.from_bytes(data[offset : offset + 4], "big")
        tag_raw = data[offset + 4 : offset + 8]
        data_start = offset + 8
        data_end = data_start + length
        if data_end + 4 > len(data):
            break
        tag = tag_raw.decode("latin-1")
        chunks.append(ImageChunk(name=tag, offset=offset, size=length))
        if tag in {"tEXt", "zTXt", "iTXt"} and len(texts) < max_text_entries:
            entry = _read_text_chunk(tag, data[data_start:data_end], max_value_length)
            if entry is not None:
                texts.append(entry)
        offset = data_end + 4
        if tag_raw == b"IEND":
            break

    return chunks, texts
