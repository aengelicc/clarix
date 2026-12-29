"""FastAPI application entry point."""
import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.analysis import router as analysis_router
from app.api.browse import router as browse_router
from app.api.fp_marks import router as fp_marks_router
from app.api.frameworks import router as frameworks_router
from app.api.projects import router as projects_router
from app.api.rules import router as rules_router
from app.api.scans import router as scans_router
from app.api.updates import router as updates_router
from app.core.auth import require_auth
from app.core.config import settings
from app.services import database
from app.services.external_scanners import select
from app.services.json_store import StoreError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    select(settings.scanners)  # stop at once on a mistyped setting
    database.take_ownership()
    yield
    database.release_ownership()


app = FastAPI(
    title="Clarix API",
    description="Pre-deployment code assessment backend",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)

_auth_dep = [Depends(require_auth)]

app.include_router(analysis_router, prefix="/api", tags=["analysis"], dependencies=_auth_dep)
app.include_router(scans_router, prefix="/api", tags=["scans"], dependencies=_auth_dep)
app.include_router(projects_router, prefix="/api", tags=["projects"], dependencies=_auth_dep)
app.include_router(browse_router, prefix="/api", tags=["browse"], dependencies=_auth_dep)
app.include_router(frameworks_router, prefix="/api", tags=["frameworks"], dependencies=_auth_dep)
app.include_router(updates_router, prefix="/api", tags=["updates"], dependencies=_auth_dep)
app.include_router(rules_router, prefix="/api", tags=["rules"], dependencies=_auth_dep)
app.include_router(fp_marks_router, prefix="/api", tags=["fp-marks"], dependencies=_auth_dep)


@app.exception_handler(StoreError)
def store_error(_request: Request, error: StoreError) -> JSONResponse:
    return JSONResponse(status_code=500, content={"detail": str(error)})


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "clarix-api"}
