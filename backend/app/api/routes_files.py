"""File upload and retrieval endpoints."""

from __future__ import annotations

import re

from fastapi import APIRouter, File, Request, UploadFile, status

from app.config import Settings
from app.core.errors import EmptyFileError, FileTooLargeError
from app.core.schemas import AnalysisResponse
from app.services import investigation_service

router = APIRouter(tags=["files"])

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_READ_CHUNK_SIZE = 1024 * 1024


def sanitize_filename(name: str | None) -> str:
    """Keep only a safe base name. Never use the raw upload name as a path."""
    if not name:
        return "upload.bin"
    cleaned = name.replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = _CONTROL_CHARS.sub("", cleaned).replace(":", "_").strip().strip(".")
    if not cleaned:
        return "upload.bin"
    return cleaned[:255]


def _read_upload_limited(upload: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = upload.file.read(_READ_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise FileTooLargeError(f"The uploaded file is larger than the limit of {max_bytes} bytes.")
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise EmptyFileError("The uploaded file is empty.")
    return data


@router.post("/files", response_model=AnalysisResponse, status_code=status.HTTP_201_CREATED)
def upload_file(request: Request, file: UploadFile = File(...)) -> AnalysisResponse:
    """Upload a file, analyse it synchronously and return the structured result."""
    settings: Settings = request.app.state.settings
    original_name = sanitize_filename(file.filename)
    data = _read_upload_limited(file, settings.max_upload_bytes)
    return investigation_service.process_upload(request.app.state.db, settings, data, original_name)


@router.get("/files/{file_id}", response_model=AnalysisResponse)
def get_file(file_id: str, request: Request) -> AnalysisResponse:
    """Return a stored file record with its latest analysis."""
    return investigation_service.get_file_analysis(request.app.state.db, file_id)
