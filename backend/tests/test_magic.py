import struct

import pytest

from app.analyzers.identification.magic import detect_type, find_embedded_signatures
from app.analyzers.identification.metadata import extract_extension, extension_matches_type
from tests.helpers import make_jpeg, make_png, make_wav, make_zip


@pytest.mark.parametrize(
    ("data", "name", "mime"),
    [
        (make_png(), "PNG", "image/png"),
        (make_jpeg(), "JPEG", "image/jpeg"),
        (b"GIF89a" + b"\x00" * 20, "GIF", "image/gif"),
        (make_zip(), "ZIP", "application/zip"),
        (b"%PDF-1.7\n1 0 obj\n", "PDF", "application/pdf"),
        (b"\x1f\x8b\x08\x00" + b"\x00" * 10, "GZIP", "application/gzip"),
        (b"7z\xbc\xaf\x27\x1c" + b"\x00" * 10, "7Z", "application/x-7z-compressed"),
        (b"Rar!\x1a\x07\x00" + b"\x00" * 10, "RAR", "application/vnd.rar"),
        (b"\x7fELF\x02\x01\x01" + b"\x00" * 20, "ELF", "application/x-elf"),
        (make_wav(), "WAVE", "audio/wav"),
        (b"RIFF" + struct.pack("<I", 4) + b"WEBP" + b"\x00" * 4, "WEBP", "image/webp"),
        (b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 20, "MP4", "video/mp4"),
        (b"SQLite format 3\x00" + b"\x00" * 20, "SQLite", "application/vnd.sqlite3"),
        (b"\xd4\xc3\xb2\xa1" + b"\x00" * 20, "PCAP", "application/vnd.tcpdump.pcap"),
        (b"\xca\xfe\xba\xbe" + b"\x00" * 20, "Java class", "application/java-vm"),
        (b"d\x00\x00\x00" + b"\x00" * 253 + b"ustar\x00" + b"\x00" * 100, "TAR", "application/x-tar"),
        (b"\x00\x00\x01\x00" + b"\x00" * 20, "ICO", "image/x-icon"),
    ],
)
def test_detects_known_signatures(data: bytes, name: str, mime: str) -> None:
    detected = detect_type(data)
    assert detected.name == name
    assert detected.mime_type == mime
    assert detected.matched_signature == name


def test_detects_plain_text() -> None:
    detected = detect_type(b"Hello, this is a plain text note.\nSecond line.\n")
    assert detected.name == "Plain text"
    assert detected.mime_type == "text/plain"
    assert detected.matched_signature is None


def test_unknown_binary_is_not_text() -> None:
    detected = detect_type(b"\x00\x01\x02\x03" * 20)
    assert detected.name == "Unknown binary"
    assert detected.mime_type == "application/octet-stream"
    assert detected.confidence < 0.5


def test_empty_data() -> None:
    assert detect_type(b"").name == "Empty"


def test_extension_aliases() -> None:
    jpeg = detect_type(make_jpeg())
    assert extension_matches_type("jpg", jpeg)
    assert extension_matches_type("jpeg", jpeg)
    assert not extension_matches_type("png", jpeg)
    assert not extension_matches_type("", jpeg)


def test_extract_extension_rules() -> None:
    assert extract_extension("photo.PNG") == "png"
    assert extract_extension("archive.tar.gz") == "gz"
    assert extract_extension("README") == ""
    assert extract_extension(".bashrc") == ""
    assert extract_extension("file.") == ""
    assert extract_extension("weird.ex-tension") == ""


def test_find_embedded_signatures_skips_offset_zero() -> None:
    data = make_png() + b"junk" + make_zip()
    hits = find_embedded_signatures(data)

    names = {hit.name for hit in hits}
    assert "ZIP" in names
    assert all(hit.offset >= 1 for hit in hits)
    zip_hit = next(hit for hit in hits if hit.name == "ZIP")
    assert zip_hit.offset == len(make_png()) + 4
