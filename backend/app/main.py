"""FastAPI entry point for CryptoBOM-Guard Member 4 Backend."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.config import CORS_ORIGINS
from app.routes.api import router

app = FastAPI(
    title="CryptoBOM-Guard Member 4 API",
    description=(
        "Central integration, normalization, ground-truth validation, testbed control, "
        "and reporting backend for Member 1 (AST), Member 2 (Binary), and Member 3 (TLS Sniffer)."
    ),
    version=__version__,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)

app.include_router(router)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "service": "CryptoBOM-Guard Member 4 Backend",
        "docs": "/api/docs",
        "health": "/api/health",
    }
