"""Authorization dependency for privileged administrative endpoints."""

from __future__ import annotations

import secrets

from fastapi import Depends, Header, HTTPException, Request, status

from src.config import Settings


def get_settings_from_request(request: Request) -> Settings:
    return request.app.state.settings


async def require_admin_auth(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
    settings: Settings = Depends(get_settings_from_request),
) -> str:
    """Validate admin API key via X-API-Key or Authorization: Bearer <key>."""
    candidate = x_api_key
    if not candidate and authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()

    if not candidate or not secrets.compare_digest(candidate, settings.admin_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid X-API-Key or Bearer token required for privileged operation.",
        )
    return candidate
