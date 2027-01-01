"""Module A pipeline: runs all identification checks on one file and builds findings."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from app.analyzers.identification.entropy import analyze_entropy
from app.analyzers.identification.hashing import compute_hashes
from app.analyzers.identification.magic import detect_type
from app.analyzers.identification.metadata import build_metadata, extract_extension
from app.analyzers.identification.signatures import analyze_signatures
from app.analyzers.identification.strings import extract_strings
from app.config import Settings
from app.core.schemas import (
    DetectedType,
    EntropyReport,
    Finding,
    Hashes,
    IdentificationReport,
    MetadataReport,
    Severity,
    SignatureReport,
    StringsReport,
)

ANALYZER_NAME = "identification"


@dataclass
class IdentificationOutcome:
    hashes: Hashes
    report: IdentificationReport


def _finding(title: str, severity: Severity, confidence: float, evidence: dict) -> Finding:
    return Finding(
        id=str(uuid4()),
        analyzer=ANALYZER_NAME,
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
    )


def _build_findings(
    detected: DetectedType,
    metadata: MetadataReport,
    entropy: EntropyReport,
    signatures: SignatureReport,
    size_bytes: int,
    high_entropy_threshold: float,
) -> list[Finding]:
    findings: list[Finding] = []

    known_type = detected.matched_signature is not None or detected.name == "Plain text"
    if metadata.extension and not metadata.extension_matches_type and known_type:
        findings.append(
            _finding(
                title=f"Extension '.{metadata.extension}' does not match detected type '{detected.name}'",
                severity=Severity.MEDIUM,
                confidence=0.9,
                evidence={
                    "extension": metadata.extension,
                    "detected_type": detected.name,
                    "mime_type": detected.mime_type,
                },
            )
        )

    if signatures.has_trailing_data and signatures.trailing_data is not None:
        trailing = signatures.trailing_data
        has_known_type = trailing.detected_type is not None
        findings.append(
            _finding(
                title=f"{trailing.size_bytes} bytes of appended data after the end of the {detected.name} data",
                severity=Severity.HIGH if has_known_type else Severity.MEDIUM,
                confidence=0.95 if has_known_type else 0.75,
                evidence={
                    "container_type": detected.name,
                    "offset": trailing.offset,
                    "size_bytes": trailing.size_bytes,
                    "entropy": trailing.entropy,
                    "detected_type": trailing.detected_type,
                },
            )
        )

    if signatures.embedded_signatures:
        names = sorted({hit.name for hit in signatures.embedded_signatures})
        findings.append(
            _finding(
                title=f"{len(signatures.embedded_signatures)} embedded file signature(s) found: {', '.join(names)}",
                severity=Severity.MEDIUM,
                confidence=0.6,
                evidence={
                    "count": len(signatures.embedded_signatures),
                    "hits": [{"name": hit.name, "offset": hit.offset} for hit in signatures.embedded_signatures],
                },
            )
        )

    if size_bytes >= 256 and entropy.bits_per_byte >= high_entropy_threshold:
        if detected.name == "Plain text":
            findings.append(
                _finding(
                    title="Text file has high entropy (possible encoded or encrypted content)",
                    severity=Severity.MEDIUM,
                    confidence=0.6,
                    evidence={"entropy": entropy.bits_per_byte, "interpretation": entropy.interpretation},
                )
            )
        else:
            findings.append(
                _finding(
                    title="High entropy content",
                    severity=Severity.INFO,
                    confidence=0.5,
                    evidence={"entropy": entropy.bits_per_byte, "interpretation": entropy.interpretation},
                )
            )

    if detected.name == "Unknown binary":
        findings.append(
            _finding(
                title="No known file signature matched",
                severity=Severity.INFO,
                confidence=0.5,
                evidence={"first_bytes_hex": metadata.first_bytes_hex},
            )
        )

    return findings


def run_identification(
    data: bytes,
    original_name: str,
    settings: Settings,
    hashes: Hashes | None = None,
) -> IdentificationOutcome:
    """Run all Module A checks. This function is pure: it does not touch storage or the network.

    Pass `hashes` when the caller already hashed the data, so the file is hashed once.
    """
    if hashes is None:
        hashes = compute_hashes(data)
    detected = detect_type(data)
    metadata = build_metadata(original_name, data, detected)
    entropy = analyze_entropy(
        data,
        block_size=settings.entropy_block_size,
        high_threshold=settings.high_entropy_threshold,
    )
    strings: StringsReport = extract_strings(
        data,
        min_length=settings.min_string_length,
        max_strings=settings.max_strings,
        max_length=settings.max_string_length,
    )
    signatures = analyze_signatures(data, detected, max_embedded_hits=settings.max_embedded_hits)
    findings = _build_findings(
        detected,
        metadata,
        entropy,
        signatures,
        len(data),
        settings.high_entropy_threshold,
    )

    warnings: list[str] = []
    if strings.truncated:
        warnings.append(
            f"String extraction returned the first {strings.returned} of {strings.total_found} strings."
        )

    report = IdentificationReport(
        detected_type=detected,
        metadata=metadata,
        entropy=entropy,
        strings=strings,
        signatures=signatures,
        findings=findings,
        warnings=warnings,
    )
    return IdentificationOutcome(hashes=hashes, report=report)
