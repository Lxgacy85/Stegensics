"""Shannon entropy analysis."""

from __future__ import annotations

import math

from app.core.schemas import EntropyRegion, EntropyReport


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 to 8.0). Empty data gives 0.0."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def classify_entropy(value: float) -> str:
    if value < 1.0:
        return "very_low"
    if value < 4.0:
        return "low"
    if value < 6.0:
        return "moderate"
    if value < 7.5:
        return "high"
    return "very_high"


def analyze_entropy(
    data: bytes,
    block_size: int = 4096,
    high_threshold: float = 7.5,
    max_regions: int = 32,
) -> EntropyReport:
    """Compute whole-file entropy, a per-block profile and merged high-entropy regions."""
    overall = shannon_entropy(data)
    if block_size <= 0:
        raise ValueError("block_size must be positive")

    blocks = [shannon_entropy(data[i : i + block_size]) for i in range(0, len(data), block_size)]

    regions: list[EntropyRegion] = []
    region_start: int | None = None
    for index, value in enumerate(blocks):
        if value >= high_threshold and region_start is None:
            region_start = index
        elif value < high_threshold and region_start is not None:
            regions.append(_make_region(data, region_start, index, block_size))
            region_start = None
    if region_start is not None:
        regions.append(_make_region(data, region_start, len(blocks), block_size))

    return EntropyReport(
        bits_per_byte=round(overall, 4),
        interpretation=classify_entropy(overall),
        block_size=block_size,
        block_count=len(blocks),
        block_mean=round(sum(blocks) / len(blocks), 4) if blocks else None,
        block_max=round(max(blocks), 4) if blocks else None,
        high_entropy_regions=regions[:max_regions],
    )


def _make_region(data: bytes, start_block: int, end_block: int, block_size: int) -> EntropyRegion:
    start = start_block * block_size
    end = min(end_block * block_size, len(data))
    return EntropyRegion(start=start, end=end, entropy=round(shannon_entropy(data[start:end]), 4))
