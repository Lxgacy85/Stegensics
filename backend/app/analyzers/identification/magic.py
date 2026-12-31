"""File type detection by magic bytes and file signatures."""

from __future__ import annotations

from dataclasses import dataclass

from app.core.schemas import DetectedType, SignatureHit


@dataclass(frozen=True)
class Signature:
    """One file signature. `offset` is the position of `magic` from the start of the file."""

    name: str
    category: str
    mime_type: str
    extensions: tuple[str, ...]
    magic: bytes
    description: str = ""
    offset: int = 0
    extra: tuple[int, bytes] | None = None
    weak: bool = False
    # A footer-like marker that is not the start of an embedded file.
    embedded: bool = True


# Order matters: specific signatures come before weak ones.
SIGNATURES: tuple[Signature, ...] = (
    Signature("PNG", "image", "image/png", ("png",), b"\x89PNG\r\n\x1a\n", "PNG image"),
    Signature("JPEG", "image", "image/jpeg", ("jpg", "jpeg", "jpe", "jfif"), b"\xff\xd8\xff", "JPEG image"),
    Signature("GIF", "image", "image/gif", ("gif",), b"GIF87a", "GIF image (87a)"),
    Signature("GIF", "image", "image/gif", ("gif",), b"GIF89a", "GIF image (89a)"),
    Signature("TIFF", "image", "image/tiff", ("tif", "tiff"), b"II*\x00", "TIFF image (little-endian)"),
    Signature("TIFF", "image", "image/tiff", ("tif", "tiff"), b"MM\x00*", "TIFF image (big-endian)"),
    Signature(
        "WAVE", "audio", "audio/wav", ("wav", "wave"), b"RIFF", "WAVE audio (RIFF container)",
        extra=(8, b"WAVE"),
    ),
    Signature(
        "WEBP", "image", "image/webp", ("webp",), b"RIFF", "WebP image (RIFF container)",
        extra=(8, b"WEBP"),
    ),
    Signature(
        "AVI", "video", "video/x-msvideo", ("avi",), b"RIFF", "AVI video (RIFF container)",
        extra=(8, b"AVI "),
    ),
    Signature(
        "MP4", "video", "video/mp4", ("mp4", "m4v", "mov"), b"ftyp",
        "ISO base media file (MP4/MOV)", offset=4,
    ),
    Signature("PDF", "document", "application/pdf", ("pdf",), b"%PDF-", "PDF document"),
    Signature("ZIP", "archive", "application/zip", ("zip",), b"PK\x03\x04", "ZIP archive"),
    Signature(
        "ZIP", "archive", "application/zip", ("zip",), b"PK\x05\x06",
        "ZIP archive (empty archive)", embedded=False,
    ),
    Signature("GZIP", "archive", "application/gzip", ("gz", "tgz"), b"\x1f\x8b\x08", "GZIP compressed data"),
    Signature("BZIP2", "archive", "application/x-bzip2", ("bz2", "tbz2"), b"BZh", "BZIP2 compressed data"),
    Signature("XZ", "archive", "application/x-xz", ("xz", "txz"), b"\xfd7zXZ\x00", "XZ compressed data"),
    Signature("7Z", "archive", "application/x-7z-compressed", ("7z",), b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    Signature("RAR", "archive", "application/vnd.rar", ("rar",), b"Rar!\x1a\x07", "RAR archive"),
    Signature("TAR", "archive", "application/x-tar", ("tar",), b"ustar", "TAR archive", offset=257),
    Signature(
        "SQLite", "data", "application/vnd.sqlite3", ("db", "sqlite", "sqlite3"),
        b"SQLite format 3\x00", "SQLite 3 database",
    ),
    Signature("ELF", "executable", "application/x-elf", ("elf", "so", "o"), b"\x7fELF", "ELF executable"),
    Signature("Java class", "executable", "application/java-vm", ("class",), b"\xca\xfe\xba\xbe", "Java class file"),
    Signature("Mach-O", "executable", "application/x-mach-o", (), b"\xcf\xfa\xed\xfe", "Mach-O executable (64-bit LE)"),
    Signature("Mach-O", "executable", "application/x-mach-o", (), b"\xce\xfa\xed\xfe", "Mach-O executable (32-bit LE)"),
    Signature("Mach-O", "executable", "application/x-mach-o", (), b"\xfe\xed\xfa\xcf", "Mach-O executable (64-bit BE)"),
    Signature("Mach-O", "executable", "application/x-mach-o", (), b"\xfe\xed\xfa\xce", "Mach-O executable (32-bit BE)"),
    Signature("OGG", "audio", "audio/ogg", ("ogg", "oga", "ogv"), b"OggS", "Ogg container"),
    Signature("FLAC", "audio", "audio/flac", ("flac",), b"fLaC", "FLAC audio"),
    Signature("PCAP", "network", "application/vnd.tcpdump.pcap", ("pcap",), b"\xd4\xc3\xb2\xa1", "PCAP capture (little-endian)"),
    Signature("PCAP", "network", "application/vnd.tcpdump.pcap", ("pcap",), b"\xa1\xb2\xc3\xd4", "PCAP capture (big-endian)"),
    Signature("PCAPNG", "network", "application/vnd.tcpdump.pcap", ("pcapng",), b"\x0a\x0d\x0d\x0a", "PCAPNG capture"),
    Signature("PSD", "image", "image/vnd.adobe.photoshop", ("psd",), b"8BPS", "Adobe Photoshop document"),
    Signature("RTF", "document", "application/rtf", ("rtf",), b"{\\rtf", "Rich Text Format document"),
    Signature("EBML", "video", "video/x-matroska", ("mkv", "webm"), b"\x1aE\xdf\xa3", "EBML container (Matroska/WebM)"),
    # Weak signatures: short or ambiguous markers. Used only for header detection.
    Signature("MP3", "audio", "audio/mpeg", ("mp3",), b"ID3", "MP3 audio with ID3 tag", weak=True),
    Signature("PE", "executable", "application/vnd.microsoft.portable-executable", ("exe", "dll", "sys"), b"MZ", "Windows PE or DOS executable", weak=True),
    Signature("ICO", "image", "image/x-icon", ("ico",), b"\x00\x00\x01\x00", "Windows icon", weak=True),
    Signature("BMP", "image", "image/bmp", ("bmp", "dib"), b"BM", "Windows bitmap", weak=True),
)

TEXT_EXTENSIONS: tuple[str, ...] = ("txt", "md", "csv", "json", "xml", "html", "htm", "log", "yaml", "yml")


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


def detect_text(data: bytes) -> DetectedType | None:
    """Return a text type when the data is valid UTF-8 with mostly printable characters."""
    sample = data[:8192]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t\f")
    if printable / len(text) < 0.95:
        return None
    return DetectedType(
        name="Plain text",
        category="text",
        mime_type="text/plain",
        extensions=list(TEXT_EXTENSIONS),
        description="UTF-8 text with mostly printable characters.",
        matched_signature=None,
        signature_offset=None,
        confidence=0.6,
    )


def detect_type(data: bytes) -> DetectedType:
    """Identify the real file type from the content, not from the extension."""
    if not data:
        return DetectedType(
            name="Empty",
            category="unknown",
            mime_type="application/x-empty",
            extensions=[],
            description="The file has no data.",
            confidence=1.0,
        )

    for sig in SIGNATURES:
        if _matches_at(data, 0, sig):
            return DetectedType(
                name=sig.name,
                category=sig.category,
                mime_type=sig.mime_type,
                extensions=list(sig.extensions),
                description=sig.description,
                matched_signature=sig.name,
                signature_offset=sig.offset,
                confidence=0.85 if sig.weak else 0.99,
            )

    text_type = detect_text(data)
    if text_type is not None:
        return text_type

    return DetectedType(
        name="Unknown binary",
        category="unknown",
        mime_type="application/octet-stream",
        extensions=[],
        description="No known signature matched and the data is not plain text.",
        matched_signature=None,
        signature_offset=None,
        confidence=0.3,
    )


def find_embedded_signatures(data: bytes, limit: int = 32) -> list[SignatureHit]:
    """Find known file signatures at any offset after 0."""
    hits: list[SignatureHit] = []
    seen: set[tuple[str, int]] = set()
    for sig in SIGNATURES:
        if sig.weak or not sig.embedded:
            continue
        pos = data.find(sig.magic, sig.offset + 1)
        while pos != -1 and len(hits) < limit:
            base = pos - sig.offset
            if base >= 1 and _matches_at(data, base, sig) and (sig.name, base) not in seen:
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
