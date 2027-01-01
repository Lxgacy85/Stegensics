"""Investigation orchestrator: runs analysis modules, builds recommendations and steps."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.analyzers.flags.pipeline import ANALYZER_NAME as FLAGS_ANALYZER
from app.analyzers.flags.pipeline import run_flags
from app.analyzers.identification.hashing import compute_hashes
from app.analyzers.identification.pipeline import ANALYZER_NAME as IDENTIFICATION_ANALYZER
from app.analyzers.identification.pipeline import run_identification
from app.analyzers.image.pipeline import ANALYZER_NAME as IMAGE_ANALYZER
from app.analyzers.image.pipeline import run_image_analysis
from app.config import Settings
from app.core.schemas import (
    Finding,
    FlagReport,
    Hashes,
    IdentificationReport,
    ImageReport,
    Recommendation,
)
from app.orchestration.recommendations import build_recommendations

ORCHESTRATOR_NAME = "orchestrator"


@dataclass
class StepResult:
    """Result of one analysis module. The service layer saves it as a record."""

    analyzer: str
    status: str
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    skip_reason: str | None = None
    error: str | None = None


@dataclass
class InvestigationOutcome:
    hashes: Hashes
    analysis: IdentificationReport
    flags: FlagReport
    image: ImageReport | None
    recommendations: list[Recommendation]
    steps: list[StepResult]
    findings: list[Finding]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _elapsed_ms(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1000)


def run_investigation(data: bytes, original_name: str, settings: Settings) -> InvestigationOutcome:
    """Run every analysis module on the bytes. This function is pure (no DB, no network)."""
    # Hash the bytes once and pass the result to every module that needs it.
    hashes = compute_hashes(data)
    steps: list[StepResult] = []

    # Module A: identification. A failure here is fatal because the report needs it.
    started = _now()
    t0 = time.perf_counter()
    identification = run_identification(data, original_name, settings, hashes=hashes)
    finished = _now()
    analysis = identification.report
    steps.append(
        StepResult(
            analyzer=IDENTIFICATION_ANALYZER,
            status="completed",
            started_at=started,
            finished_at=finished,
            duration_ms=_elapsed_ms(t0),
            findings=list(analysis.findings),
            metrics={
                "findings": len(analysis.findings),
                "strings_found": analysis.strings.total_found,
                "entropy": analysis.entropy.bits_per_byte,
                "embedded_signatures": len(analysis.signatures.embedded_signatures),
            },
            warnings=list(analysis.warnings),
        )
    )

    # Module G (basic): flag detection. A failure is isolated and reported in the step.
    started = _now()
    t0 = time.perf_counter()
    try:
        flags = run_flags(data, max_matches=settings.max_flag_matches)
        flag_status = "completed"
        flag_error: str | None = None
        flag_metrics: dict[str, Any] = {
            "matches": len(flags.matches),
            "findings": len(flags.findings),
        }
        flag_warnings = list(flags.warnings)
    except Exception as exc:  # noqa: BLE001 - isolate module failure
        flags = FlagReport(
            warnings=["Flag detection failed. Other results are still valid."],
        )
        flag_status = "failed"
        flag_error = f"{type(exc).__name__}: {exc}"
        flag_metrics = {}
        flag_warnings = list(flags.warnings)
    finished = _now()
    steps.append(
        StepResult(
            analyzer=FLAGS_ANALYZER,
            status=flag_status,
            started_at=started,
            finished_at=finished,
            duration_ms=_elapsed_ms(t0),
            findings=list(flags.findings),
            metrics=flag_metrics,
            warnings=flag_warnings,
            error=flag_error,
        )
    )

    # Module D: image analysis. Run only for image files. A failure is isolated.
    image: ImageReport | None = None
    started = _now()
    t0 = time.perf_counter()
    if analysis.detected_type.category != "image":
        finished = _now()
        steps.append(
            StepResult(
                analyzer=IMAGE_ANALYZER,
                status="skipped",
                started_at=started,
                finished_at=finished,
                duration_ms=0,
                skip_reason="The detected type is not an image.",
            )
        )
    else:
        try:
            image = run_image_analysis(
                data,
                max_pixels=settings.max_image_pixels,
                max_lsb_extract_bytes=settings.max_lsb_extract_bytes,
            )
            image_status = "completed"
            image_error: str | None = None
            image_warnings = list(image.warnings)
            image_metrics: dict[str, Any] = {
                "format": image.image.format,
                "width": image.image.width,
                "height": image.image.height,
                "pixels_analyzed": image.lsb.pixels_analyzed if image.lsb else 0,
                "lsb_suspicious": bool(image.lsb and image.lsb.suspicious),
                "embedded_signatures": len(image.lsb.embedded_signatures) if image.lsb else 0,
                "flag_candidates": len(image.lsb.flag_candidates) if image.lsb else 0,
                "findings": len(image.findings),
            }
            image_findings = list(image.findings)
        except Exception as exc:  # noqa: BLE001 - isolate module failure
            image = None
            image_status = "failed"
            image_error = f"{type(exc).__name__}: {exc}"
            image_warnings = ["Image analysis failed. Other results are still valid."]
            image_metrics = {}
            image_findings = []
        finished = _now()
        steps.append(
            StepResult(
                analyzer=IMAGE_ANALYZER,
                status=image_status,
                started_at=started,
                finished_at=finished,
                duration_ms=_elapsed_ms(t0),
                findings=image_findings,
                metrics=image_metrics,
                warnings=image_warnings,
                error=image_error,
            )
        )

    recommendations = build_recommendations(analysis, flags, image)
    all_findings = list(analysis.findings) + list(flags.findings)
    if image is not None:
        all_findings.extend(image.findings)

    return InvestigationOutcome(
        hashes=hashes,
        analysis=analysis,
        flags=flags,
        image=image,
        recommendations=recommendations,
        steps=steps,
        findings=all_findings,
    )
