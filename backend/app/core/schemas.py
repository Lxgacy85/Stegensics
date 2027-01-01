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


class ImageInfo(BaseModel):
    format: str
    width: int
    height: int
    mode: str
    frames: int = 1
    animated: bool = False
    pixel_count: int


class ImageChunk(BaseModel):
    name: str
    offset: int
    size: int


class ImageTextEntry(BaseModel):
    key: str
    value: str
    source: Literal["png_text", "info"]


class ImageChannelStats(BaseModel):
    channel: str
    one_ratio: float
    chi_square_statistic: float
    p_value: float
    suspicious: bool = False


class LsbFlagCandidate(BaseModel):
    value: str
    prefix: str
    offset: int


class LsbAnalysis(BaseModel):
    pixels_analyzed: int
    truncated: bool = False
    min_pixels_for_chi_square: int = 1024
    channels: list[ImageChannelStats] = Field(default_factory=list)
    suspicious: bool = False
    extracted_bytes: int = 0
    embedded_signatures: list[SignatureHit] = Field(default_factory=list)
    flag_candidates: list[LsbFlagCandidate] = Field(default_factory=list)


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


class ImageReport(BaseModel):
    image: ImageInfo
    png_chunks: list[ImageChunk] = Field(default_factory=list)
    text_entries: list[ImageTextEntry] = Field(default_factory=list)
    lsb: LsbAnalysis | None = None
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


class FlagMatch(BaseModel):
    value: str
    prefix: str
    source: Literal["ascii", "utf-16le"]
    offset: int
    confidence: float = Field(ge=0.0, le=1.0)


class FlagReport(BaseModel):
    matches: list[FlagMatch] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    prefixes_checked: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class Recommendation(BaseModel):
    id: str
    title: str
    reason: str
    priority: Literal["high", "medium", "low"]
    suggested_module: str


class StepInfo(BaseModel):
    id: str
    analyzer: str
    status: str
    skip_reason: str | None = None
    started_at: datetime
    finished_at: datetime | None = None
    duration_ms: int | None = None
    metrics: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None


class InvestigationReport(BaseModel):
    """Snapshot stored for one investigation."""

    analysis: IdentificationReport
    flags: FlagReport
    image: ImageReport | None = None
    recommendations: list[Recommendation] = Field(default_factory=list)


class AnalysisResponse(BaseModel):
    file: FileInfo
    investigation: InvestigationInfo
    analysis: IdentificationReport
    flags: FlagReport = Field(default_factory=FlagReport)
    image: ImageReport | None = None
    recommendations: list[Recommendation] = Field(default_factory=list)
    steps: list[StepInfo] = Field(default_factory=list)


class InvestigationHistoryItem(BaseModel):
    id: str
    status: str
    analyzer: str
    pipeline_version: str
    created_at: datetime
    completed_at: datetime | None = None
    duration_ms: int | None = None
    findings_count: int = 0
    flag_count: int = 0
    recommendation_count: int = 0


class InvestigationHistoryResponse(BaseModel):
    file_id: str
    investigations: list[InvestigationHistoryItem] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str
    pipeline_version: str
