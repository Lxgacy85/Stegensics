"""Byte builders for test fixtures. They avoid the need for binary sample files."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from typing import Any

import numpy as np
from PIL import Image


def png_chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def make_png(
    width: int = 2,
    height: int = 2,
    appended: bytes = b"",
    text: dict[str, str] | None = None,
) -> bytes:
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    text_chunks = b"".join(
        png_chunk(b"tEXt", key.encode("latin-1") + b"\x00" + value.encode("latin-1"))
        for key, value in (text or {}).items()
    )
    body = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + text_chunks
        + png_chunk(b"IDAT", zlib.compress(raw))
        + png_chunk(b"IEND", b"")
    )
    return body + appended


def _png_bytes(array: np.ndarray) -> bytes:
    buffer = io.BytesIO()
    Image.fromarray(array).save(buffer, format="PNG")
    return buffer.getvalue()


def _even_pixel_array(width: int, height: int, mode: str) -> np.ndarray:
    channels = {"L": 1, "RGB": 3, "RGBA": 4}[mode]
    count = width * height * channels
    # Even byte values only. The byte pairs (2k, 2k+1) are then not equalised.
    values = ((np.arange(count) % 127) * 2).astype(np.uint8)
    if channels == 1:
        return values.reshape(height, width)
    return values.reshape(height, width, channels)


def _payload_bits(payload: bytes) -> list[int]:
    return [(byte >> bit) & 1 for byte in payload for bit in range(8)]


def make_even_png(width: int = 64, height: int = 64, mode: str = "RGB") -> bytes:
    """A clean PNG whose byte pairs are deliberately unequal (no LSB embedding)."""
    return _png_bytes(_even_pixel_array(width, height, mode))


def make_stego_png(
    payload: bytes,
    width: int = 64,
    height: int = 64,
    mode: str = "RGB",
) -> bytes:
    """A PNG with `payload` in the LSBs of all channels, followed by balanced bits."""
    array = _even_pixel_array(width, height, mode)
    bits = _payload_bits(payload)
    total = array.size
    filler = [index % 2 for index in range(max(total - len(bits), 0))]
    mixed = np.array((bits + filler)[:total], dtype=np.uint8).reshape(array.shape)
    stego = (array & 0xFE) | mixed
    return _png_bytes(stego)


def make_jpeg(tail: bytes = b"\xff\xd9") -> bytes:
    # Minimal byte string with a JPEG SOI/APP0 start and an EOI marker.
    header = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    return header + b"\x00\x11\x22\x33" * 8 + tail


def make_zip(member_name: str = "note.txt", content: bytes = b"hello", compress: bool = True) -> bytes:
    buffer = io.BytesIO()
    method = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buffer, "w", method) as archive:
        archive.writestr(member_name, content)
    return buffer.getvalue()


def make_wav(sample_count: int = 8) -> bytes:
    samples = b"\x00\x00" * sample_count
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(samples)) + samples
    return b"RIFF" + struct.pack("<I", len(body)) + body


def upload(client: Any, name: str, data: bytes, content_type: str = "application/octet-stream") -> Any:
    return client.post("/api/v1/files", files={"file": (name, data, content_type)})
