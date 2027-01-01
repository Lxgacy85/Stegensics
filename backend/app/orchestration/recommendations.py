"""Recommendation builder: suggests next steps from the current evidence."""

from __future__ import annotations

from uuid import uuid4

from app.core.schemas import FlagReport, IdentificationReport, ImageReport, Recommendation

IMAGE_TYPES = frozenset({"PNG", "BMP", "GIF", "TIFF", "WEBP", "PSD"})
AUDIO_TYPES = frozenset({"WAVE", "MP3", "FLAC", "OGG"})
ARCHIVE_TYPES = frozenset({"ZIP", "RAR", "7Z", "GZIP", "BZIP2", "XZ", "TAR"})


def _rec(
    title: str,
    reason: str,
    priority: str,
    suggested_module: str,
) -> Recommendation:
    return Recommendation(
        id=str(uuid4()),
        title=title,
        reason=reason,
        priority=priority,  # type: ignore[arg-type]
        suggested_module=suggested_module,
    )


def build_recommendations(
    identification: IdentificationReport,
    flags: FlagReport,
    image: ImageReport | None = None,
) -> list[Recommendation]:
    """Build ordered recommendations. High priority items come first."""
    recs: list[Recommendation] = []
    detected = identification.detected_type
    signatures = identification.signatures
    entropy = identification.entropy

    if flags.matches:
        recs.append(
            _rec(
                title="Verify the detected flag candidates",
                reason=f"Flag scan found {len(flags.matches)} candidate(s) in the file.",
                priority="high",
                suggested_module="flags",
            )
        )

    if signatures.has_trailing_data and signatures.trailing_data is not None:
        trailing = signatures.trailing_data
        recs.append(
            _rec(
                title="Extract the appended data",
                reason=(
                    f"{trailing.size_bytes} bytes follow the logical end of the file "
                    f"at offset {trailing.offset}."
                ),
                priority="high",
                suggested_module="carving",
            )
        )

    if signatures.embedded_signatures:
        recs.append(
            _rec(
                title="Investigate the embedded file signatures",
                reason=(
                    f"{len(signatures.embedded_signatures)} embedded signature(s) were found. "
                    "They can be a hidden or appended file."
                ),
                priority="medium",
                suggested_module="carving",
            )
        )

    if identified_extension_mismatch(identification):
        recs.append(
            _rec(
                title="Use the detected type instead of the extension",
                reason=(
                    f"The extension '.{identification.metadata.extension}' does not match "
                    f"the detected type '{detected.name}'."
                ),
                priority="medium",
                suggested_module="identification",
            )
        )

    if image is not None and image.lsb is not None:
        lsb = image.lsb
        if lsb.flag_candidates or lsb.embedded_signatures:
            recs.append(
                _rec(
                    title="Review the payload found in the LSB bit stream",
                    reason=(
                        f"The LSB bit stream contains {len(lsb.flag_candidates)} flag "
                        f"candidate(s) and {len(lsb.embedded_signatures)} file signature(s)."
                    ),
                    priority="high",
                    suggested_module="image_analysis",
                )
            )
        elif lsb.suspicious:
            recs.append(
                _rec(
                    title="Check the image for LSB steganography",
                    reason=(
                        "The chi-square test shows equalised LSB byte pairs in at least one channel."
                    ),
                    priority="high",
                    suggested_module="image_analysis",
                )
            )

    if detected.name in IMAGE_TYPES and not (
        image is not None and image.lsb is not None and image.lsb.suspicious
    ):
        recs.append(
            _rec(
                title="Check the image for steganography",
                reason=(
                    f"{detected.name} images can hide data in pixels (LSB), metadata or chunks."
                ),
                priority="medium",
                suggested_module="image_analysis",
            )
        )

    if detected.name in AUDIO_TYPES:
        recs.append(
            _rec(
                title="Analyze the audio for hidden data",
                reason="Audio files can hide data in samples, metadata or the spectrogram.",
                priority="medium",
                suggested_module="audio_analysis",
            )
        )

    if detected.name in ARCHIVE_TYPES:
        recs.append(
            _rec(
                title="Inspect the archive contents",
                reason=(
                    "Archive members can contain the flag or another file that needs analysis. "
                    "List the members without extracting unsafe paths."
                ),
                priority="medium",
                suggested_module="archive_analysis",
            )
        )

    if entropy.interpretation in {"high", "very_high"}:
        if detected.name == "Plain text":
            recs.append(
                _rec(
                    title="Try decoding the high-entropy text",
                    reason="High-entropy text is often encoded or encrypted content.",
                    priority="medium",
                    suggested_module="encoding_analysis",
                )
            )
        else:
            recs.append(
                _rec(
                    title="Review the high-entropy regions",
                    reason=(
                        "High entropy can mean compressed or encrypted data, "
                        "or a hidden payload."
                    ),
                    priority="low",
                    suggested_module="entropy_analysis",
                )
            )

    if detected.name == "Unknown binary":
        recs.append(
            _rec(
                title="Inspect the raw bytes and strings",
                reason="No known signature matched. Review the header, strings and byte patterns.",
                priority="low",
                suggested_module="hex_review",
            )
        )

    if not recs:
        recs.append(
            _rec(
                title="Review the extracted strings for clues",
                reason="No strong signal was found. Read the strings and metadata by hand.",
                priority="low",
                suggested_module="strings_review",
            )
        )

    order = {"high": 0, "medium": 1, "low": 2}
    recs.sort(key=lambda rec: order[rec.priority])
    return recs


def identified_extension_mismatch(identification: IdentificationReport) -> bool:
    metadata = identification.metadata
    detected = identification.detected_type
    known_type = detected.matched_signature is not None or detected.name == "Plain text"
    return bool(metadata.extension and not metadata.extension_matches_type and known_type)
