from app.analyzers.identification.magic import detect_type
from app.analyzers.identification.signatures import analyze_signatures
from tests.helpers import make_jpeg, make_png, make_zip


def test_clean_png_has_no_trailing_data() -> None:
    data = make_png()
    report = analyze_signatures(data, detect_type(data))

    assert report.has_trailing_data is False
    assert report.trailing_data is None
    assert report.expected_end_offset == len(data)
    assert report.footers[0].name == "IEND chunk"
    assert report.embedded_signatures == []


def test_png_with_appended_text() -> None:
    png = make_png()
    data = png + b"hidden payload"
    report = analyze_signatures(data, detect_type(data))

    assert report.has_trailing_data is True
    assert report.trailing_data is not None
    assert report.trailing_data.offset == len(png)
    assert report.trailing_data.size_bytes == len(b"hidden payload")
    assert report.trailing_data.detected_type is None
    assert report.trailing_data.first_bytes_hex == b"hidden payload".hex()


def test_png_with_appended_zip() -> None:
    png = make_png()
    data = png + make_zip()
    report = analyze_signatures(data, detect_type(data))

    assert report.has_trailing_data is True
    assert report.trailing_data is not None
    assert report.trailing_data.offset == len(png)
    assert report.trailing_data.detected_type == "ZIP"
    zip_hits = [hit for hit in report.embedded_signatures if hit.name == "ZIP"]
    assert len(zip_hits) == 1
    assert zip_hits[0].offset == len(png)


def test_jpeg_with_appended_data() -> None:
    jpeg = make_jpeg()
    data = jpeg + b"secret!!"
    report = analyze_signatures(data, detect_type(data))

    assert report.has_trailing_data is True
    assert report.trailing_data is not None
    assert report.trailing_data.offset == len(jpeg)
    assert report.footers[0].name == "EOI marker (FF D9)"


def test_zip_with_appended_data() -> None:
    archive = make_zip()
    data = archive + b"tail"
    report = analyze_signatures(data, detect_type(data))

    assert report.has_trailing_data is True
    assert report.trailing_data is not None
    assert report.trailing_data.offset == len(archive)
    assert report.trailing_data.size_bytes == 4
    # ZIP entry headers are not reported as embedded ZIP files.
    assert report.embedded_signatures == []


def test_zip_with_inner_png_is_reported_as_embedded() -> None:
    archive = make_zip("image.png", make_png(), compress=False)
    report = analyze_signatures(archive, detect_type(archive))

    assert any(hit.name == "PNG" for hit in report.embedded_signatures)
    assert report.has_trailing_data is False


def test_plain_text_has_no_signature_analysis() -> None:
    data = b"just some text without any footer"
    report = analyze_signatures(data, detect_type(data))

    assert report.expected_end_offset is None
    assert report.has_trailing_data is False
    assert report.embedded_signatures == []
