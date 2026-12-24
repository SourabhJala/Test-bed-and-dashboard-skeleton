"""Runtime configuration for the CryptoBOM-Guard Member 4 backend.

All scanner executable paths can be overridden via environment variables without
modifying source code. Defaults look up executables on PATH and common local
build locations relative to the repository parent directory.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent
TESTBED_DIR = REPO_ROOT / "testbed"
ANSWERS_FILE = REPO_ROOT / "answers.json"
DATA_DIR = Path(os.environ.get("CRYPTOBOM_DATA_DIR", str(BACKEND_DIR / "data")))
STATE_FILE = DATA_DIR / "state.json"

DEFAULT_SCAN_TIMEOUT_SECONDS = int(os.environ.get("CRYPTOBOM_SCAN_TIMEOUT", "60"))
DEFAULT_TESTBED_TIMEOUT_SECONDS = int(os.environ.get("CRYPTOBOM_TESTBED_TIMEOUT", "30"))
MAX_IMPORT_BYTES = int(os.environ.get("CRYPTOBOM_MAX_IMPORT_BYTES", str(10 * 1024 * 1024)))  # 10 MB

CORS_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "CRYPTOBOM_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
    ).split(",")
    if origin.strip()
]

# Allowed directory roots that scanner APIs may target (prevents arbitrary filesystem scanning).
def get_allowed_roots() -> list[Path]:
    roots = [REPO_ROOT.resolve(), DATA_DIR.resolve()]
    extra = os.environ.get("CRYPTOBOM_ALLOWED_ROOTS", "")
    for item in extra.split(os.pathsep):
        item = item.strip()
        if item:
            roots.append(Path(item).resolve())
    return roots


@dataclass(frozen=True)
class ScannerConfig:
    ast_bin: str | None = field(default_factory=lambda: os.environ.get("CRYPTOBOM_AST_BIN") or None)
    binary_bin: str | None = field(default_factory=lambda: os.environ.get("CRYPTOBOM_BINARY_BIN") or None)
    tls_bin: str | None = field(default_factory=lambda: os.environ.get("CRYPTOBOM_TLS_BIN") or None)
    scan_timeout: int = DEFAULT_SCAN_TIMEOUT_SECONDS
    testbed_timeout: int = DEFAULT_TESTBED_TIMEOUT_SECONDS


def get_scanner_config() -> ScannerConfig:
    return ScannerConfig()
