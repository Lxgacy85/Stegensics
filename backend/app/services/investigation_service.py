"""Upload processing: store the file, run identification, save records."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.analyzers.identification.magic import detect_type
from app.analyzers.identification.metadata import extract_extension
from app.analyzers.identification.pipeline import ANALYZER_NAME, run_identification
from app.config import Settings
from app.core.errors import NotFoundError
from app.core.schemas import (
    AnalysisResponse,
    FileInfo,
    Hashes,
    IdentificationReport,
    InvestigationInfo,
)
from app.storage import repository
from app.storage.db import Database
from app.storage.models import AnalysisStep, FileRecord, FindingRecord, Investigation


def _now() -> datetime:
    return datetime.now(timezone.utc)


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
        created_at=record.created_at,
    )


def _investigation_info(investigation: Investigation) -> InvestigationInfo:
    return InvestigationInfo(
        id=investigation.id,
        status=investigation.status,
        analyzer=investigation.analyzer,
        pipeline_version=investigation.pipeline_version,
        created_at=investigation.created_at,
        completed_at=investigation.completed_at,
        duration_ms=investigation.duration_ms,
    )


def process_upload(
    db: Database,
    settings: Settings,
    data: bytes,
    original_name: str,
) -> AnalysisResponse:
    """Analyse an uploaded file and store the result. The analysis runs synchronously."""
    started = _now()
    outcome = run_identification(data, original_name, settings)
    report = outcome.report
    hashes = outcome.hashes
    stored_path = _store_file(settings, hashes.sha256, data)
    finished = _now()
    duration_ms = int((finished - started).total_seconds() * 1000)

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
                detected_type=report.detected_type.name,
                mime_type=report.detected_type.mime_type,
                entropy=report.entropy.bits_per_byte,
                stored_path=str(stored_path),
                created_at=started,
            )
            session.add(record)
            session.flush()

        investigation = Investigation(
            id=str(uuid.uuid4()),
            file_id=record.id,
            status="completed",
            analyzer=ANALYZER_NAME,
            pipeline_version=settings.pipeline_version,
            created_at=started,
            completed_at=finished,
            duration_ms=duration_ms,
            result_json=report.model_dump(mode="json"),
        )
        session.add(investigation)
        session.flush()

        step = AnalysisStep(
            id=str(uuid.uuid4()),
            investigation_id=investigation.id,
            analyzer=ANALYZER_NAME,
            status="completed",
            started_at=started,
            finished_at=finished,
            duration_ms=duration_ms,
            metrics_json={
                "findings": len(report.findings),
                "strings_found": report.strings.total_found,
                "entropy": report.entropy.bits_per_byte,
                "embedded_signatures": len(report.signatures.embedded_signatures),
            },
            warnings_json=list(report.warnings),
        )
        session.add(step)
        session.flush()

        for finding in report.findings:
            session.add(
                FindingRecord(
                    id=finding.id,
                    investigation_id=investigation.id,
                    step_id=step.id,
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
            analysis=report,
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
        report = IdentificationReport.model_validate(investigation.result_json)
        return AnalysisResponse(
            file=_file_info(record),
            investigation=_investigation_info(investigation),
            analysis=report,
        )
