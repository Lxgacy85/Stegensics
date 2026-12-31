"""Byte builders for test fixtures. They avoid the need for binary sample files."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from typing import Any


def png_chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def make_png(width: int = 2, height: int = 2, appended: bytes = b"") -> bytes:
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    body = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + png_chunk(b"IDAT", zlib.compress(raw))
        + png_chunk(b"IEND", b"")
    )
    return body + appended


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
