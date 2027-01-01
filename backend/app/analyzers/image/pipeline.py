"""Module D pipeline: image properties, PNG chunks, metadata and LSB steganography checks."""

from __future__ import annotations

import io
import warnings as py_warnings
from uuid import uuid4

from PIL import Image, UnidentifiedImageError

from app.analyzers.image.lsb import analyze_lsb, channel_arrays
from app.analyzers.image.png_chunks import parse_png_chunks
from app.core.schemas import (
    Finding,
    ImageInfo,
    ImageReport,
    ImageTextEntry,
    LsbAnalysis,
    Severity,
)

ANALYZER_NAME = "image_analysis"

_INFO_TEXT_KEYS = frozenset(
    {
        "comment",
        "description",
        "title",
        "author",
        "artist",
        "software",
        "copyright",
        "source",
        "parameters",
        "disclaimer",
        "warning",
    }
)
MAX_INFO_ENTRIES = 32
MAX_TEXT_VALUE_LENGTH = 512


def _finding(
    title: str,
    severity: Severity,
    confidence: float,
    evidence: dict,
) -> Finding:
    return Finding(
        id=str(uuid4()),
        analyzer=ANALYZER_NAME,
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
    )


def _info_text_entries(image: Image.Image) -> list[ImageTextEntry]:
    entries: list[ImageTextEntry] = []
    for key, value in image.info.items():
        if len(entries) >= MAX_INFO_ENTRIES:
            break
        if not isinstance(value, str):
            continue
        if str(key).lower() not in _INFO_TEXT_KEYS:
            continue
        entries.append(
            ImageTextEntry(
                key=str(key)[:128],
                value=value[:MAX_TEXT_VALUE_LENGTH],
                source="info",
            )
        )
    return entries


def _build_findings(
    lsb: LsbAnalysis,
    text_entries: list[ImageTextEntry],
) -> list[Finding]:
    findings: list[Finding] = []

    suspicious_channels = [item.channel for item in lsb.channels if item.suspicious]
    if suspicious_channels:
        findings.append(
            _finding(
                title=(
                    "LSB of channels "
                    + ", ".join(suspicious_channels)
                    + " look equalised (possible LSB steganography)"
                ),
                severity=Severity.MEDIUM,
                confidence=0.6,
                evidence={
                    "channels": [
                        item.model_dump() for item in lsb.channels if item.suspicious
                    ],
                    "pixels_analyzed": lsb.pixels_analyzed,
                },
            )
        )

    if lsb.embedded_signatures:
        names = sorted({hit.name for hit in lsb.embedded_signatures})
        findings.append(
            _finding(
                title=(
                    f"LSB bit stream contains {len(lsb.embedded_signatures)} "
                    f"file signature(s): {', '.join(names)}"
                ),
                severity=Severity.HIGH,
                confidence=0.8,
                evidence={
                    "signatures": [
                        {"name": hit.name, "offset": hit.offset}
                        for hit in lsb.embedded_signatures
                    ],
                },
            )
        )

    for candidate in lsb.flag_candidates:
        findings.append(
            _finding(
                title=f"Flag candidate found in the LSB bit stream: {candidate.value}",
                severity=Severity.HIGH,
                confidence=0.7,
                evidence={
                    "value": candidate.value,
                    "prefix": candidate.prefix,
                    "offset": candidate.offset,
                    "source": "lsb",
                },
            )
        )

    if text_entries:
        findings.append(
            _finding(
                title=f"Image contains {len(text_entries)} text metadata entry(s)",
                severity=Severity.INFO,
                confidence=0.5,
                evidence={"keys": [entry.key for entry in text_entries]},
            )
        )

    return findings


def run_image_analysis(
    data: bytes,
    *,
    max_pixels: int = 4_000_000,
    max_lsb_extract_bytes: int = 65536,
) -> ImageReport:
    """Decode the image and build the image report. Pure function (no DB, no network).

    Raises an error when the image cannot be decoded. The orchestrator isolates it.
    """
    with py_warnings.catch_warnings():
        # Pillow raises a warning for large images. Our upload limit and pixel cap control the work.
        py_warnings.simplefilter("ignore")
        try:
            with Image.open(io.BytesIO(data)) as image:
                image_format = image.format or "unknown"
                width, height = image.size
                mode = image.mode
                frames = int(getattr(image, "n_frames", 1) or 1)
                animated = bool(getattr(image, "is_animated", False))
                channels = channel_arrays(image)
                lsb = analyze_lsb(
                    channels,
                    max_pixels=max_pixels,
                    max_extract_bytes=max_lsb_extract_bytes,
                )
                info_entries = _info_text_entries(image) if image_format != "PNG" else []
        except UnidentifiedImageError as exc:
            raise ValueError(f"Image could not be decoded: {exc}") from exc

    info = ImageInfo(
        format=image_format,
        width=width,
        height=height,
        mode=mode,
        frames=frames,
        animated=animated,
        pixel_count=width * height,
    )

    if image_format == "PNG":
        png_chunks, text_entries = parse_png_chunks(data)
    else:
        png_chunks, text_entries = [], info_entries

    warnings: list[str] = []
    if lsb.truncated:
        warnings.append(
            f"LSB analysis used the first {lsb.pixels_analyzed} pixels and the first "
            f"{lsb.extracted_bytes} extracted bytes."
        )
    if image_format == "PSD":
        warnings.append("Pillow provides only partial PSD support. Layer data is not analysed.")

    findings = _build_findings(lsb, text_entries)
    return ImageReport(
        image=info,
        png_chunks=png_chunks,
        text_entries=text_entries,
        lsb=lsb,
        findings=findings,
        warnings=warnings,
    )
