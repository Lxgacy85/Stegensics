"""Basic file metadata. Deeper format metadata (EXIF and more) comes with Module B."""

from __future__ import annotations

from pathlib import PurePosixPath

from app.core.schemas import DetectedType, MetadataReport


def extract_extension(name: str) -> str:
    """Return the lowercase extension without the dot, or an empty string."""
    base = PurePosixPath(name.replace("\\", "/")).name
    if "." not in base:
        return ""
    if base.startswith(".") and base.count(".") == 1:
        return ""
    extension = base.rsplit(".", 1)[-1].strip().lower()
    if not extension or len(extension) > 12 or not extension.isalnum():
        return ""
    return extension


def extension_matches_type(extension: str, detected: DetectedType) -> bool:
    if not extension:
        return False
    return extension in detected.extensions


def build_metadata(original_name: str, data: bytes, detected: DetectedType) -> MetadataReport:
    extension = extract_extension(original_name)
    return MetadataReport(
        original_name=original_name,
        extension=extension,
        size_bytes=len(data),
        first_bytes_hex=data[:16].hex(),
        extension_matches_type=extension_matches_type(extension, detected),
    )
