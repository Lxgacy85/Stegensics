"""Investigation history and snapshot retrieval endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.core.schemas import AnalysisResponse, InvestigationHistoryResponse
from app.services import investigation_service

router = APIRouter(tags=["investigations"])


@router.get("/files/{file_id}/investigations", response_model=InvestigationHistoryResponse)
def list_investigations(file_id: str, request: Request) -> InvestigationHistoryResponse:
    """Return every investigation for a file, newest first."""
    return investigation_service.list_file_investigations(request.app.state.db, file_id)


@router.get("/investigations/{investigation_id}", response_model=AnalysisResponse)
def get_investigation(investigation_id: str, request: Request) -> AnalysisResponse:
    """Return one stored investigation snapshot by its id."""
    return investigation_service.get_investigation_analysis(
        request.app.state.db, investigation_id
    )
