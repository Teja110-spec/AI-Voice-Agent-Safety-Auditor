"""FastAPI application factory, lifespan orchestration, and static frontend serving."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from src.api.routes import router
from src.config import Settings, get_settings
from src.database.sqlite_repo import SQLiteAuditRepository
from src.policies.registry import PolicyRegistry
from src.workers.pipeline import AuditPipelineService


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application with bounded worker pool and SQLite WAL."""
    settings = custom_settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        repo = SQLiteAuditRepository(
            db_path=settings.sqlite_path,
            busy_timeout_ms=settings.sqlite_busy_timeout_ms,
        )
        await repo.initialize()

        registry = PolicyRegistry(
            policies_dir=settings.policies_dir,
            active_version=settings.active_policy_version,
        )
        for doc in registry.list_versions():
            await repo.save_policy_version(doc)

        pipeline = AuditPipelineService(
            settings=settings,
            repository=repo,
            policy_registry=registry,
        )
        await pipeline.start()

        app.state.settings = settings
        app.state.repository = repo
        app.state.policy_registry = registry
        app.state.pipeline = pipeline

        try:
            yield
        finally:
            await pipeline.stop()
            await repo.close()

    app = FastAPI(
        title="Yubi AI Voice Agent Safety & Invariant Verification API",
        version="1.0.0",
        description=(
            "Deterministic FSM safety invariant verification, versioned policy auditing, "
            "optional Gemini contextual semantic analysis, and empirical benchmarking."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(router)

    # Serve built Vite frontend if present (used in Docker / production single-origin mode).
    frontend_dist = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if frontend_dist.exists() and (frontend_dist / "index.html").exists():
        assets_dir = frontend_dist / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                from fastapi import HTTPException

                raise HTTPException(status_code=404, detail="API endpoint not found.")
            dist_root = frontend_dist.resolve()
            candidate = (dist_root / full_path).resolve()
            if full_path and candidate.is_relative_to(dist_root) and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(dist_root / "index.html")

    return app


app = create_app()
