"""@brief Point d'entrée ASGI PaySwitch (`uvicorn app.main:create_app --factory`)."""

from app.infrastructure.http.main import create_app

__all__ = ["create_app"]
