"""LSB (least significant bit) steganography checks for Module D.

This module uses two classic, explainable checks on the decoded pixel data:
1. Chi-square attack: LSB embedding tends to equalise the counts of byte pairs
   (2k, 2k+1). A high p-value means the pairs look equalised.
2. Sequential LSB extraction: read the LSB of every channel value in pixel order
   and look for known file signatures and flag patterns in the bit stream.

The chi-square p-value uses the Wilson-Hilferty normal approximation. It is a
heuristic signal, not proof of steganography.
"""

from __future__ import annotations

import math

import numpy as np
from PIL import Image

from app.analyzers.flags.pipeline import FLAG_PATTERN
from app.analyzers.identification.magic import SIGNATURES, Signature
from app.core.schemas import (
    ImageChannelStats,
    LsbAnalysis,
    LsbFlagCandidate,
    SignatureHit,
)

MIN_PIXELS_FOR_CHI_SQUARE = 1024
CHI_SQUARE_SUSPICION_P = 0.95
MAX_LSB_SIGNATURE_HITS = 8
MAX_LSB_FLAG_HITS = 8


def channel_arrays(image: Image.Image) -> list[tuple[str, np.ndarray]]:
    """Return named 2D uint8 arrays for the image channels."""
    mode = image.mode
    if mode == "P":
        # Palette indices are their own byte values. Analysing them keeps LSB data in the palette index.
        return [("P", np.asarray(image, dtype=np.uint8))]
    if mode == "L":
        return [("L", np.asarray(image, dtype=np.uint8))]
    if mode == "LA":
        arr = np.asarray(image, dtype=np.uint8)
        return [("L", arr[..., 0]), ("A", arr[..., 1])]
    if mode in ("RGB", "RGBA"):
        arr = np.asarray(image, dtype=np.uint8)
        names = ["R", "G", "B", "A"][: arr.shape[2]]
        return [(name, arr[..., i]) for i, name in enumerate(names)]
    # Modes such as CMYK, 1 or 16-bit greyscale are converted to RGB for a stable 8-bit check.
    arr = np.asarray(image.convert("RGB"), dtype=np.uint8)
    return [(name, arr[..., i]) for i, name in enumerate(["R", "G", "B"])]


def chi_square_sf(statistic: float, degrees_of_freedom: int) -> float:
    """Upper-tail probability of the chi-square distribution (Wilson-Hilferty approximation)."""
    if degrees_of_freedom <= 0 or statistic <= 0:
        return 1.0
    z = (
        (statistic / degrees_of_freedom) ** (1.0 / 3.0)
        - (1.0 - 2.0 / (9.0 * degrees_of_freedom))
    ) / math.sqrt(2.0 / (9.0 * degrees_of_freedom))
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def channel_statistics(name: str, values: np.ndarray) -> ImageChannelStats:
    """Run the chi-square pair test and LSB ones-ratio on one channel."""
    counts = np.bincount(values, minlength=256).astype(np.float64)
    sample_size = int(values.size)
    ones_ratio = float(np.count_nonzero(values & 1) / sample_size) if sample_size else 0.0
    statistic = 0.0
    active_pairs = 0
    for k in range(128):
        even, odd = counts[2 * k], counts[2 * k + 1]
        expected = (even + odd) / 2.0
        if expected <= 0:
            continue
        active_pairs += 1
        statistic += ((even - expected) ** 2 + (odd - expected) ** 2) / expected
    degrees_of_freedom = max(active_pairs - 1, 1)
    p_value = chi_square_sf(statistic, degrees_of_freedom)
    suspicious = (
        sample_size >= MIN_PIXELS_FOR_CHI_SQUARE and p_value >= CHI_SQUARE_SUSPICION_P
    )
    return ImageChannelStats(
        channel=name,
        one_ratio=round(ones_ratio, 4),
        chi_square_statistic=round(statistic, 4),
        p_value=round(p_value, 6),
        suspicious=suspicious,
    )


def _matches_at(data: bytes, base: int, sig: Signature) -> bool:
    start = base + sig.offset
    if data[start : start + len(sig.magic)] != sig.magic:
        return False
    if sig.extra is not None:
        extra_offset, extra_magic = sig.extra
        extra_start = base + extra_offset
        if data[extra_start : extra_start + len(extra_magic)] != extra_magic:
            return False
    return True


def find_signatures(data: bytes, limit: int = MAX_LSB_SIGNATURE_HITS) -> list[SignatureHit]:
    """Find known file signatures anywhere in the extracted byte stream, including offset 0."""
    hits: list[SignatureHit] = []
    seen: set[tuple[str, int]] = set()
    for sig in SIGNATURES:
        if sig.weak or not sig.embedded:
            continue
        pos = data.find(sig.magic)
        while pos != -1 and len(hits) < limit:
            base = pos - sig.offset
            if base >= 0 and _matches_at(data, base, sig) and (sig.name, base) not in seen:
                seen.add((sig.name, base))
                hits.append(
                    SignatureHit(
                        name=sig.name,
                        offset=base,
                        mime_type=sig.mime_type,
                        description=sig.description,
                    )
                )
            pos = data.find(sig.magic, pos + 1)
    hits.sort(key=lambda hit: hit.offset)
    return hits[:limit]


def find_flag_candidates(data: bytes, limit: int = MAX_LSB_FLAG_HITS) -> list[LsbFlagCandidate]:
    """Find flag patterns in the extracted byte stream (ASCII view)."""
    candidates: list[LsbFlagCandidate] = []
    text = data.decode("latin-1")
    for match in FLAG_PATTERN.finditer(text):
        if len(candidates) >= limit:
            break
        value = match.group(0)
        candidates.append(
            LsbFlagCandidate(
                value=value,
                prefix=value.split("{", 1)[0],
                offset=match.start(),
            )
        )
    return candidates


def extract_lsb_bytes(
    channels: list[tuple[str, np.ndarray]],
    max_bytes: int,
) -> tuple[bytes, int, bool]:
    """Pack the LSB of every channel value in pixel order into bytes.

    Returns (extracted_bytes, pixel_count_used, truncated).
    """
    if not channels:
        return b"", 0, False
    pixel_count = int(channels[0][1].size)
    bits = np.stack([values.reshape(-1) & 1 for _, values in channels], axis=1)
    flat_bits = bits.reshape(-1)
    truncated = flat_bits.size > max_bytes * 8
    flat_bits = flat_bits[: max_bytes * 8]
    usable_bits = (flat_bits.size // 8) * 8
    extracted = np.packbits(flat_bits[:usable_bits], bitorder="little").tobytes()
    return extracted, pixel_count, truncated


def analyze_lsb(
    channels: list[tuple[str, np.ndarray]],
    max_pixels: int = 4_000_000,
    max_extract_bytes: int = 65536,
) -> LsbAnalysis:
    """Run the chi-square check and the sequential LSB extraction on the channels."""
    if not channels:
        return LsbAnalysis(pixels_analyzed=0)

    total_pixels = int(channels[0][1].size)
    truncated = total_pixels > max_pixels
    limited = [
        (name, values.reshape(-1)[:max_pixels]) for name, values in channels
    ]
    stats = [channel_statistics(name, values) for name, values in limited]
    pixels_analyzed = min(total_pixels, max_pixels)
    suspicious = any(item.suspicious for item in stats)

    extracted, _pixels, extract_truncated = extract_lsb_bytes(limited, max_extract_bytes)
    truncated = truncated or extract_truncated
    signatures = find_signatures(extracted)
    flags = find_flag_candidates(extracted)

    return LsbAnalysis(
        pixels_analyzed=pixels_analyzed,
        truncated=truncated,
        min_pixels_for_chi_square=MIN_PIXELS_FOR_CHI_SQUARE,
        channels=stats,
        suspicious=suspicious,
        extracted_bytes=len(extracted),
        embedded_signatures=signatures,
        flag_candidates=flags,
    )
