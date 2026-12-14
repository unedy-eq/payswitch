"""@brief Moteur SQLAlchemy 2.0 asynchrone et fabrique de sessions."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.infrastructure.config import get_settings


class Base(DeclarativeBase):
    """@brief Classe de base déclarative SQLAlchemy 2.0 pour les 6 tables PaySwitch."""


def build_engine(database_url: str | None = None) -> AsyncEngine:
    """@brief Construit un moteur SQLAlchemy asynchrone pour la production ou les tests."""
    url = database_url or get_settings().database_url
    kwargs: dict[str, object] = {"pool_pre_ping": True}
    if not url.startswith("sqlite"):
        kwargs["pool_size"] = 10
        kwargs["max_overflow"] = 20
    return create_async_engine(url, **kwargs)


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """@brief Initialise paresseusement et retourne la fabrique de sessions asynchrones."""
    global _engine, _session_factory
    if _session_factory is None:
        _engine = build_engine()
        _session_factory = async_sessionmaker(
            bind=_engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """@brief Dépendance FastAPI fournissant une session DB asynchrone par requête."""
    factory = get_session_factory()
    async with factory() as session:
        yield session
