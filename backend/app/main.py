import threading
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import admin, auth, blocking, bulk, categories, dashboard, reports, scans, threats, vendors
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.rate_limit import SecurityAndRateLimitMiddleware
import app.models  # noqa: F401
from app.services.bootstrap_service import bootstrap_system

settings = get_settings()

_db_init_lock = threading.Lock()
_db_initialized = False


def ensure_database_initialized() -> None:
    global _db_initialized
    if _db_initialized:
        return
    with _db_init_lock:
        if _db_initialized:
            return
        Base.metadata.create_all(bind=engine)
        db = SessionLocal()
        try:
            bootstrap_system(db)
        finally:
            db.close()
        _db_initialized = True


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_database_initialized()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Enterprise Worldwide URL Threat Intelligence, Reputation Analysis & 150-Category Classification Platform",
    lifespan=lifespan,
)


@app.middleware("http")
async def _lazy_init_middleware(request: Request, call_next):
    ensure_database_initialized()
    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SecurityAndRateLimitMiddleware)

API_PREFIX = "/api/v1"
app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(dashboard.router, prefix=API_PREFIX)
app.include_router(scans.router, prefix=API_PREFIX)
app.include_router(bulk.router, prefix=API_PREFIX)
app.include_router(categories.router, prefix=API_PREFIX)
app.include_router(vendors.router, prefix=API_PREFIX)
app.include_router(threats.router, prefix=API_PREFIX)
app.include_router(blocking.router, prefix=API_PREFIX)
app.include_router(reports.router, prefix=API_PREFIX)
app.include_router(admin.router, prefix=API_PREFIX)


@app.get("/")
def root():
    return {
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "docs": "/docs",
        "health": "/api/v1/health",
    }
