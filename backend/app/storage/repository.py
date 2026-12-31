"""Query helpers for files and investigations."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.storage.models import FileRecord, Investigation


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
