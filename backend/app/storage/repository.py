"""Query helpers for files and investigations."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.storage.models import AnalysisStep, FileRecord, FindingRecord, Investigation


def get_file(session: Session, file_id: str) -> FileRecord | None:
    return session.get(FileRecord, file_id)


def get_file_by_sha256(session: Session, sha256: str) -> FileRecord | None:
    statement = select(FileRecord).where(FileRecord.sha256 == sha256)
    return session.scalars(statement).one_or_none()


def get_latest_investigation(session: Session, file_id: str) -> Investigation | None:
    statement = (
        select(Investigation)
        .where(Investigation.file_id == file_id)
        .order_by(Investigation.created_at.desc())
        .limit(1)
    )
    return session.scalars(statement).one_or_none()


def get_investigation(session: Session, investigation_id: str) -> Investigation | None:
    return session.get(Investigation, investigation_id)


def list_investigations(session: Session, file_id: str) -> list[Investigation]:
    statement = (
        select(Investigation)
        .where(Investigation.file_id == file_id)
        .order_by(Investigation.created_at.desc())
    )
    return list(session.scalars(statement))


def list_steps(session: Session, investigation_id: str) -> list[AnalysisStep]:
    statement = (
        select(AnalysisStep)
        .where(AnalysisStep.investigation_id == investigation_id)
        .order_by(AnalysisStep.started_at.asc())
    )
    return list(session.scalars(statement))


def list_findings(session: Session, investigation_id: str) -> list[FindingRecord]:
    statement = select(FindingRecord).where(FindingRecord.investigation_id == investigation_id)
    return list(session.scalars(statement))
