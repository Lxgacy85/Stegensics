import pytest

from app.analyzers.identification.entropy import analyze_entropy, classify_entropy, shannon_entropy


def test_empty_data_has_zero_entropy() -> None:
    assert shannon_entropy(b"") == 0.0


def test_single_byte_value_has_zero_entropy() -> None:
    assert shannon_entropy(b"\x00" * 1000) == 0.0


def test_all_byte_values_have_max_entropy() -> None:
    assert shannon_entropy(bytes(range(256))) == pytest.approx(8.0)


def test_two_equally_likely_symbols_have_one_bit() -> None:
    assert shannon_entropy(b"\x00\x01" * 500) == pytest.approx(1.0)


@pytest.mark.parametrize(
    ("value", "label"),
    [(0.0, "very_low"), (0.9, "very_low"), (1.0, "low"), (3.99, "low"), (4.0, "moderate"), (6.0, "high"), (7.49, "high"), (7.5, "very_high"), (8.0, "very_high")],
)
def test_classify_entropy(value: float, label: str) -> None:
    assert classify_entropy(value) == label


def test_high_entropy_region_is_detected_and_merged() -> None:
    block = 256
    noise = bytes((i * 73 + 19) % 256 for i in range(block * 2))
    data = b"A" * block + noise + b"A" * block

    report = analyze_entropy(data, block_size=block, high_threshold=7.5)

    assert report.block_size == block
    assert report.block_count == 4
    assert len(report.high_entropy_regions) == 1
    region = report.high_entropy_regions[0]
    assert region.start == block
    assert region.end == block * 3
    assert region.entropy >= 7.5


def test_no_high_entropy_regions_for_zero_data() -> None:
    report = analyze_entropy(b"\x00" * 10_000, block_size=1024)
    assert report.bits_per_byte == 0.0
    assert report.interpretation == "very_low"
    assert report.high_entropy_regions == []
    assert report.block_count == 10


def test_invalid_block_size_is_rejected() -> None:
    with pytest.raises(ValueError):
        analyze_entropy(b"abc", block_size=0)
