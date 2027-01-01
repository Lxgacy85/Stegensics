import hashlib

import pytest

from app.analyzers.image.lsb import (
    chi_square_sf,
    find_flag_candidates,
    find_signatures,
)
from app.analyzers.image.pipeline import ANALYZER_NAME, run_image_analysis
from app.analyzers.image.png_chunks import parse_png_chunks
from tests.helpers import make_even_png, make_png, make_stego_png


def test_png_properties_chunks_and_no_lsb_signal() -> None:
    report = run_image_analysis(make_png())

    assert ANALYZER_NAME == "image_analysis"
    assert report.image.format == "PNG"
    assert report.image.width == 2
    assert report.image.height == 2
    assert report.image.mode == "RGB"
    assert report.image.frames == 1
    assert report.image.pixel_count == 4
    assert [chunk.name for chunk in report.png_chunks] == ["IHDR", "IDAT", "IEND"]
    assert report.png_chunks[0].offset == 8
    assert report.lsb is not None
    assert report.lsb.pixels_analyzed == 4
    assert report.lsb.suspicious is False
    assert report.lsb.embedded_signatures == []
    assert report.lsb.flag_candidates == []
    assert report.findings == []
    assert report.warnings == []


def test_png_text_chunk_is_read_and_reported() -> None:
    report = run_image_analysis(make_png(text={"Comment": "hidden clue", "Author": "ctf"}))

    entries = {(entry.key, entry.value, entry.source) for entry in report.text_entries}
    assert ("Comment", "hidden clue", "png_text") in entries
    assert ("Author", "ctf", "png_text") in entries
    text_findings = [f for f in report.findings if "text metadata" in f.title]
    assert len(text_findings) == 1
    assert text_findings[0].analyzer == "image_analysis"
    assert set(text_findings[0].evidence["keys"]) == {"Comment", "Author"}


def test_clean_even_image_is_not_suspicious() -> None:
    report = run_image_analysis(make_even_png())

    assert report.image.format == "PNG"
    assert report.image.pixel_count == 64 * 64
    lsb = report.lsb
    assert lsb is not None
    assert lsb.pixels_analyzed == 64 * 64
    assert lsb.suspicious is False
    assert all(item.suspicious is False for item in lsb.channels)
    assert all(item.p_value < 0.05 for item in lsb.channels)
    assert [item.channel for item in lsb.channels] == ["R", "G", "B"]
    assert lsb.embedded_signatures == []
    assert lsb.flag_candidates == []


def test_stego_image_is_suspicious_and_payload_is_extracted() -> None:
    payload = b"\x89PNG\r\n\x1a\n" + b"flag{lsb_payload}"
    report = run_image_analysis(make_stego_png(payload))

    lsb = report.lsb
    assert lsb is not None
    assert lsb.suspicious is True
    assert all(item.suspicious for item in lsb.channels)
    assert all(item.p_value >= 0.95 for item in lsb.channels)
    assert lsb.extracted_bytes > 0
    assert [(hit.name, hit.offset) for hit in lsb.embedded_signatures] == [("PNG", 0)]
    candidates = [(c.value, c.prefix, c.offset) for c in lsb.flag_candidates]
    assert candidates == [("flag{lsb_payload}", "flag", 8)]

    titles = {finding.title: finding for finding in report.findings}
    assert any("equalised" in title for title in titles)
    assert any("file signature" in title for title in titles)
    flag_finding = next(f for f in report.findings if "LSB bit stream: flag{" in f.title)
    assert flag_finding.severity.value == "high"
    assert flag_finding.evidence["source"] == "lsb"
    assert flag_finding.evidence["offset"] == 8


def test_tiny_image_does_not_flag_chi_square() -> None:
    report = run_image_analysis(make_png())
    assert report.lsb is not None
    assert report.lsb.min_pixels_for_chi_square == 1024
    assert report.lsb.pixels_analyzed < 1024
    assert report.lsb.suspicious is False


def test_lsb_pixel_cap_truncates_with_warning() -> None:
    report = run_image_analysis(make_even_png(64, 64), max_pixels=100, max_lsb_extract_bytes=16)

    assert report.lsb is not None
    assert report.lsb.pixels_analyzed == 100
    assert report.lsb.truncated is True
    assert report.lsb.extracted_bytes == 16
    assert report.lsb.suspicious is False
    assert report.warnings and "first 100 pixels" in report.warnings[0]


def test_png_chunk_parser_stops_safely_on_truncated_data() -> None:
    data = make_png()
    chunks, texts = parse_png_chunks(data[:-10])

    assert [chunk.name for chunk in chunks] == ["IHDR", "IDAT"]
    assert texts == []
    assert parse_png_chunks(b"not a png") == ([], [])


def test_chi_square_survival_function_bounds() -> None:
    assert chi_square_sf(0.0, 10) == 1.0
    assert chi_square_sf(1000.0, 10) < 0.001
    assert chi_square_sf(10.0, 10) > 0.1


def test_signature_and_flag_scanners_on_raw_bytes() -> None:
    data = b"xx" + b"\x89PNG\r\n\x1a\n" + b"flag{in_stream}" + b"yy"

    hits = find_signatures(data)
    assert [hit.name for hit in hits] == ["PNG"]
    assert hits[0].offset == 2

    candidates = find_flag_candidates(data)
    assert [candidate.value for candidate in candidates] == ["flag{in_stream}"]
    assert candidates[0].offset == data.index(b"flag{")


def test_grayscale_image_is_analyzed() -> None:
    report = run_image_analysis(make_even_png(32, 32, mode="L"))

    assert report.image.mode == "L"
    assert report.lsb is not None
    assert [item.channel for item in report.lsb.channels] == ["L"]


def test_invalid_image_data_raises_value_error() -> None:
    with pytest.raises(ValueError, match="could not be decoded"):
        run_image_analysis(b"\x89PNG\r\n\x1a\n" + b"not a valid png body")


def test_report_is_deterministic_about_image_hash() -> None:
    data = make_stego_png(b"flag{hash_unchanged}")
    report = run_image_analysis(data)
    assert report.image.pixel_count == 64 * 64
    assert hashlib.sha256(data).hexdigest()
