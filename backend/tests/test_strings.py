import pytest

from app.analyzers.identification.strings import extract_strings


def test_extracts_ascii_strings_with_offsets() -> None:
    data = b"\x00\x01hello\x00world!\x00\xff"
    report = extract_strings(data, min_length=4)

    assert report.total_found == 2
    assert report.truncated is False
    assert [(item.offset, item.value) for item in report.items] == [(2, "hello"), (8, "world!")]


def test_short_runs_are_ignored() -> None:
    report = extract_strings(b"\x00abc\x00defg\x00", min_length=4)
    assert [item.value for item in report.items] == ["defg"]


def test_extracts_utf16le_strings() -> None:
    data = b"\x00\x00" + "flag{test}".encode("utf-16le") + b"\x00\x00"
    report = extract_strings(data, min_length=4)

    utf16_items = [item for item in report.items if item.encoding == "utf-16le"]
    assert len(utf16_items) == 1
    assert utf16_items[0].offset == 2
    assert utf16_items[0].value == "flag{test}"


def test_max_strings_truncates_and_sets_flag() -> None:
    data = b"\x00".join(b"string%02d" % i for i in range(10))
    report = extract_strings(data, min_length=4, max_strings=3)

    assert report.total_found >= 10
    assert report.returned == 3
    assert report.truncated is True
    assert len(report.items) == 3


def test_long_strings_are_clipped() -> None:
    report = extract_strings(b"A" * 100, min_length=4, max_length=10)
    assert report.items[0].value == "A" * 10


def test_invalid_min_length_is_rejected() -> None:
    with pytest.raises(ValueError):
        extract_strings(b"hello", min_length=0)
