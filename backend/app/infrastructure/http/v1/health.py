"""@brief Endpoints de santé liveness (`/health`) et readiness (`/ready`)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.persistence.database import get_db

router = APIRouter(tags=["health"])


@router.get("/health")
@router.get("/v1/health")
async def health_check() -> dict[str, str]:
    """@brief Sonde liveness vérifiant que le processus FastAPI répond."""
    return {"status": "ok"}


@router.get("/ready")
async def readiness_check(db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    """@brief Sonde readiness vérifiant la connectivité active vers la base de données."""
    try:
        await db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "DATABASE_UNAVAILABLE", "message": "Base de données indisponible."},
        ) from exc
    return {"status": "ready", "database": "ok"}
