"""Pydantic models used by analyzers and API responses."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Hashes(BaseModel):
    md5: str
    sha1: str
    sha256: str


class DetectedType(BaseModel):
    name: str
    category: str
    mime_type: str
    extensions: list[str]
    description: str
    matched_signature: str | None = None
    signature_offset: int | None = None
    confidence: float = Field(ge=0.0, le=1.0)


class MetadataReport(BaseModel):
    original_name: str
    extension: str
    size_bytes: int
    first_bytes_hex: str
    extension_matches_type: bool


class EntropyRegion(BaseModel):
    start: int
    end: int
    entropy: float


class EntropyReport(BaseModel):
    bits_per_byte: float
    interpretation: Literal["very_low", "low", "moderate", "high", "very_high"]
    block_size: int
    block_count: int
    block_mean: float | None = None
    block_max: float | None = None
    high_entropy_regions: list[EntropyRegion] = Field(default_factory=list)


class StringItem(BaseModel):
    offset: int
    encoding: Literal["ascii", "utf-16le"]
    value: str


class StringsReport(BaseModel):
    total_found: int
    returned: int
    truncated: bool
    items: list[StringItem] = Field(default_factory=list)


class SignatureHit(BaseModel):
    name: str
    offset: int
    mime_type: str
    description: str


class FooterHit(BaseModel):
    name: str
    offset: int


class TrailingData(BaseModel):
    offset: int
    size_bytes: int
    entropy: float
    detected_type: str | None = None
    first_bytes_hex: str


class SignatureReport(BaseModel):
    expected_end_offset: int | None = None
    footers: list[FooterHit] = Field(default_factory=list)
    has_trailing_data: bool = False
    trailing_data: TrailingData | None = None
    embedded_signatures: list[SignatureHit] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    analyzer: str = "identification"
    title: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)


class IdentificationReport(BaseModel):
    detected_type: DetectedType
    metadata: MetadataReport
    entropy: EntropyReport
    strings: StringsReport
    signatures: SignatureReport
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class FileInfo(BaseModel):
    id: str
    original_name: str
    extension: str
    size_bytes: int
    hashes: Hashes
    created_at: datetime


class InvestigationInfo(BaseModel):
    id: str
    status: str
    analyzer: str
    pipeline_version: str
    created_at: datetime
    completed_at: datetime | None = None
    duration_ms: int | None = None


class AnalysisResponse(BaseModel):
    file: FileInfo
    investigation: InvestigationInfo
    analysis: IdentificationReport


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str
    pipeline_version: str
