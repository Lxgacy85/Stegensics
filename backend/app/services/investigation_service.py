"""Upload processing: store the file, run the investigation, save records."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.analyzers.identification.metadata import extract_extension
from app.config import Settings
from app.core.errors import NotFoundError
from app.core.schemas import (
    AnalysisResponse,
    FileInfo,
    FlagReport,
    Hashes,
    IdentificationReport,
    ImageReport,
    InvestigationHistoryItem,
    InvestigationHistoryResponse,
    InvestigationInfo,
    InvestigationReport,
    Recommendation,
    StepInfo,
)
from app.orchestration.orchestrator import ORCHESTRATOR_NAME, run_investigation
from app.storage import repository
from app.storage.db import Database
from app.storage.models import AnalysisStep, FileRecord, FindingRecord, Investigation


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime | None) -> datetime | None:
    """SQLite drops the timezone, so treat naive timestamps as UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _store_file(settings: Settings, sha256: str, data: bytes) -> Path:
    """Store the bytes by content hash. The name is hex only, so it cannot traverse paths."""
    files_dir = settings.files_dir
    files_dir.mkdir(parents=True, exist_ok=True)
    target = files_dir / sha256
    if not target.exists():
        temp = files_dir / f"{sha256}.tmp"
        temp.write_bytes(data)
        temp.replace(target)
    return target


def _file_info(record: FileRecord) -> FileInfo:
    return FileInfo(
        id=record.id,
        original_name=record.original_name,
        extension=extract_extension(record.original_name),
        size_bytes=record.size_bytes,
        hashes=Hashes(md5=record.md5, sha1=record.sha1, sha256=record.sha256),
        created_at=_as_utc(record.created_at),
    )


def _investigation_info(investigation: Investigation) -> InvestigationInfo:
    return InvestigationInfo(
        id=investigation.id,
        status=investigation.status,
        analyzer=investigation.analyzer,
        pipeline_version=investigation.pipeline_version,
        created_at=_as_utc(investigation.created_at),
        completed_at=_as_utc(investigation.completed_at),
        duration_ms=investigation.duration_ms,
    )


def _step_info(step: AnalysisStep) -> StepInfo:
    return StepInfo(
        id=step.id,
        analyzer=step.analyzer,
        status=step.status,
        skip_reason=step.skip_reason,
        started_at=_as_utc(step.started_at),
        finished_at=_as_utc(step.finished_at),
        duration_ms=step.duration_ms,
        metrics=step.metrics_json or {},
        warnings=step.warnings_json or [],
        error=step.error,
    )


def _load_snapshot(
    investigation: Investigation,
) -> tuple[IdentificationReport, FlagReport, ImageReport | None, list[Recommendation]]:
    """Read the stored report. Older snapshots contain the identification report only."""
    snapshot: dict[str, Any] = investigation.result_json or {}
    if "analysis" in snapshot:
        report = InvestigationReport.model_validate(snapshot)
        return report.analysis, report.flags, report.image, report.recommendations
    legacy = IdentificationReport.model_validate(snapshot)
    return legacy, FlagReport(), None, []


def _build_response(
    session,
    record: FileRecord,
    investigation: Investigation,
) -> AnalysisResponse:
    analysis, flags, image, recommendations = _load_snapshot(investigation)
    steps = repository.list_steps(session, investigation.id)
    return AnalysisResponse(
        file=_file_info(record),
        investigation=_investigation_info(investigation),
        analysis=analysis,
        flags=flags,
        image=image,
        recommendations=recommendations,
        steps=[_step_info(step) for step in steps],
    )


def _snapshot_counts(snapshot: dict[str, Any] | None) -> tuple[int, int, int]:
    """Return (findings, flags, recommendations) counts for a stored snapshot."""
    data = snapshot or {}
    if "analysis" not in data:
        findings = data.get("findings") or []
        return len(findings), 0, 0
    analysis = data.get("analysis") or {}
    flags = data.get("flags") or {}
    image = data.get("image") or {}
    recommendations = data.get("recommendations") or []
    findings_count = (
        len(analysis.get("findings") or [])
        + len(flags.get("findings") or [])
        + len(image.get("findings") or [])
    )
    return findings_count, len(flags.get("matches") or []), len(recommendations)


def process_upload(
    db: Database,
    settings: Settings,
    data: bytes,
    original_name: str,
) -> AnalysisResponse:
    """Analyse an uploaded file and store the result. The analysis runs synchronously."""
    started = _now()
    outcome = run_investigation(data, original_name, settings)
    hashes = outcome.hashes
    stored_path = _store_file(settings, hashes.sha256, data)
    finished = _now()
    duration_ms = int((finished - started).total_seconds() * 1000)
    snapshot = InvestigationReport(
        analysis=outcome.analysis,
        flags=outcome.flags,
        image=outcome.image,
        recommendations=outcome.recommendations,
    )

    with db.session() as session:
        record = repository.get_file_by_sha256(session, hashes.sha256)
        if record is None:
            record = FileRecord(
                id=str(uuid.uuid4()),
                sha256=hashes.sha256,
                md5=hashes.md5,
                sha1=hashes.sha1,
                size_bytes=len(data),
                original_name=original_name,
                detected_type=outcome.analysis.detected_type.name,
                mime_type=outcome.analysis.detected_type.mime_type,
                entropy=outcome.analysis.entropy.bits_per_byte,
                stored_path=str(stored_path),
                created_at=started,
            )
            session.add(record)
            session.flush()

        investigation = Investigation(
            id=str(uuid.uuid4()),
            file_id=record.id,
            status="completed",
            analyzer=ORCHESTRATOR_NAME,
            pipeline_version=settings.pipeline_version,
            created_at=started,
            completed_at=finished,
            duration_ms=duration_ms,
            result_json=snapshot.model_dump(mode="json"),
        )
        session.add(investigation)
        session.flush()

        step_records: list[AnalysisStep] = []
        step_ids: dict[str, str] = {}
        for step_result in outcome.steps:
            step_id = str(uuid.uuid4())
            step_record = AnalysisStep(
                id=step_id,
                investigation_id=investigation.id,
                analyzer=step_result.analyzer,
                status=step_result.status,
                skip_reason=step_result.skip_reason,
                started_at=step_result.started_at,
                finished_at=step_result.finished_at,
                duration_ms=step_result.duration_ms,
                metrics_json=step_result.metrics,
                warnings_json=step_result.warnings,
                error=step_result.error,
            )
            session.add(step_record)
            step_records.append(step_record)
            step_ids.setdefault(step_result.analyzer, step_id)
        session.flush()

        for finding in outcome.findings:
            session.add(
                FindingRecord(
                    id=finding.id,
                    investigation_id=investigation.id,
                    step_id=step_ids.get(finding.analyzer),
                    analyzer=finding.analyzer,
                    title=finding.title,
                    severity=finding.severity.value,
                    confidence=finding.confidence,
                    evidence_json=finding.evidence,
                )
            )
        session.commit()

        return AnalysisResponse(
            file=_file_info(record),
            investigation=_investigation_info(investigation),
            analysis=outcome.analysis,
            flags=outcome.flags,
            image=outcome.image,
            recommendations=outcome.recommendations,
            steps=[_step_info(step) for step in step_records],
        )


def get_file_analysis(db: Database, file_id: str) -> AnalysisResponse:
    """Return the stored file record with its latest analysis."""
    with db.session() as session:
        record = repository.get_file(session, file_id)
        if record is None:
            raise NotFoundError(f"File '{file_id}' was not found.")
        investigation = repository.get_latest_investigation(session, record.id)
        if investigation is None or investigation.result_json is None:
            raise NotFoundError(f"No analysis exists for file '{file_id}'.")
        return _build_response(session, record, investigation)


def get_investigation_analysis(db: Database, investigation_id: str) -> AnalysisResponse:
    """Return one stored investigation snapshot by its id."""
    with db.session() as session:
        investigation = repository.get_investigation(session, investigation_id)
        if investigation is None or investigation.result_json is None:
            raise NotFoundError(f"Investigation '{investigation_id}' was not found.")
        record = repository.get_file(session, investigation.file_id)
        if record is None:
            raise NotFoundError(f"File for investigation '{investigation_id}' was not found.")
        return _build_response(session, record, investigation)


def list_file_investigations(db: Database, file_id: str) -> InvestigationHistoryResponse:
    """Return the investigation history of a file, newest first."""
    with db.session() as session:
        record = repository.get_file(session, file_id)
        if record is None:
            raise NotFoundError(f"File '{file_id}' was not found.")
        investigations = repository.list_investigations(session, record.id)
        items: list[InvestigationHistoryItem] = []
        for investigation in investigations:
            findings_count, flag_count, recommendation_count = _snapshot_counts(
                investigation.result_json
            )
            items.append(
                InvestigationHistoryItem(
                    id=investigation.id,
                    status=investigation.status,
                    analyzer=investigation.analyzer,
                    pipeline_version=investigation.pipeline_version,
                    created_at=_as_utc(investigation.created_at),
                    completed_at=_as_utc(investigation.completed_at),
                    duration_ms=investigation.duration_ms,
                    findings_count=findings_count,
                    flag_count=flag_count,
                    recommendation_count=recommendation_count,
                )
            )
        return InvestigationHistoryResponse(file_id=record.id, investigations=items)
