from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as api_router
from app.core.config import settings
from app.core.database import SessionLocal, init_db
from app.models.db_models import SecurityEvent
from app.services.ingestion_service import load_showcase_scenario


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        if db.query(SecurityEvent).count() == 0:
            scenario_dir = settings.data_dir / "scenarios" / "operation_midnight_pivot"
            if scenario_dir.exists():
                load_showcase_scenario(db, reset_first=False)
    finally:
        db.close()
    yield


app = FastAPI(
    title="SentinelX — Threat Detection, Attack Correlation & Investigation API",
    version=settings.app_version,
    description=(
        "Defensive Security Operations Center (SOC) platform with multi-source telemetry ingestion, "
        "Sigma-compatible rule detection, NetworkX attack correlation, MITRE ATT&CK coverage, "
        "STIX 2.1 threat intelligence enrichment, case management, and Isolation Forest anomaly detection."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)

FRONTEND_DIST = settings.base_dir / "frontend" / "dist"
if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.exists() and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST / "index.html"))
