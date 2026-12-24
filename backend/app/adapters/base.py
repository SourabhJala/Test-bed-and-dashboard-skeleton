"""Base scanner adapter contract for CryptoBOM-Guard Member 4 integration."""

from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AdapterStatus:
    id: str
    name: str
    member: str
    language: str
    repository: str
    executable: str | None
    available: bool
    schema_variant: str | None
    status_reason: str
    command_template: str
    install_hint: str
    known_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "member": self.member,
            "language": self.language,
            "repository": self.repository,
            "executable": self.executable,
            "available": self.available,
            "schema_variant": self.schema_variant,
            "status_reason": self.status_reason,
            "command_template": self.command_template,
            "install_hint": self.install_hint,
            "known_notes": list(self.known_notes),
        }


@dataclass
class RawScanResult:
    scanner_id: str
    scanner_name: str
    target: str
    status: str  # "completed" | "failed" | "unavailable" | "timed_out"
    started_at: str
    finished_at: str
    duration_ms: int
    raw_payload: Any = None
    command: list[str] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


def find_executable(configured_path: str | None, candidate_names: list[str], local_candidates: list[Path]) -> str | None:
    """Resolve an executable path from explicit config, local build directories, or PATH."""
    if configured_path:
        p = Path(configured_path).expanduser()
        if p.is_file():
            return str(p.resolve())
        found = shutil.which(configured_path)
        if found:
            return found

    for local_path in local_candidates:
        if local_path.is_file():
            return str(local_path.resolve())

    for name in candidate_names:
        found = shutil.which(name)
        if found:
            return found

    return None


class BaseScannerAdapter(ABC):
    """Abstract adapter interface implemented independently for Members 1, 2, and 3."""

    scanner_id: str
    scanner_name: str
    member: str
    language: str
    repository: str

    @abstractmethod
    def get_status(self) -> AdapterStatus:
        """Inspect runtime availability without executing a scan."""

    @abstractmethod
    def scan(self, **kwargs: Any) -> RawScanResult:
        """Execute the external scanner and return its raw parsed output honestly."""
