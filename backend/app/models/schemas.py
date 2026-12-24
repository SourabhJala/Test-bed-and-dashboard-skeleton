"""Shared Pydantic request/response schemas for the FastAPI backend."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SourceType = Literal["ast", "binary", "tls"]
ConfidenceType = Literal["high", "medium", "low"]
SeverityType = Literal["critical", "high", "medium", "low", "safe"]
ScanStatusType = Literal["completed", "failed", "unavailable", "timed_out"]


class UnifiedFinding(BaseModel):
    id: str
    source: SourceType
    algorithm: str
    key_size: int | None = None
    location: str
    service: str | None = None
    severity: SeverityType
    confidence: ConfidenceType
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    scanner: str
    timestamp: str
    # Optional enriched fields aligned with Member 3 risk-engine and TLS metadata
    tls_version: str | None = None
    cipher_suite: str | None = None
    replacement: str | None = None
    policy_rule: str | None = None
    canonical_algorithm: str | None = None
    origin: Literal["scan", "import"] = "scan"
    scan_id: str | None = None


class AstScanRequest(BaseModel):
    target_path: str = Field(
        default="testbed",
        description="Relative workspace path or allowed directory/file to scan with Member 1's AST scanner.",
    )


class BinaryScanRequest(BaseModel):
    target_path: str = Field(
        default="testbed/binary/crypto_demo",
        description="Relative workspace path to an ELF or supported binary file for Member 2's binary scanner.",
    )


class TlsScanRequest(BaseModel):
    mode: Literal["pcap", "live"] = Field(
        default="pcap",
        description="Offline pcap replay ('pcap') or live interface capture ('live').",
    )
    pcap_path: str | None = Field(
        default=None,
        description="Relative path to a .pcap / .pcapng file when mode='pcap'.",
    )
    interface: str = Field(
        default="lo",
        description="Loopback or capture interface when mode='live'.",
    )
    port: int = Field(default=4433, ge=1, le=65535)
    duration_seconds: int = Field(default=5, ge=1, le=30)


class ImportJsonRequest(BaseModel):
    payload: Any
    source_name: str = "uploaded.json"
    default_source: SourceType | None = None
    replace_existing: bool = False


class ScannerInfo(BaseModel):
    id: SourceType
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
    known_notes: list[str] = Field(default_factory=list)


class ScanRecord(BaseModel):
    id: str
    scanner_id: SourceType
    scanner_name: str
    target: str
    status: ScanStatusType
    started_at: str
    finished_at: str
    duration_ms: int
    findings_count: int
    command: list[str] = Field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    error: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TestbedRunRequest(BaseModel):
    action: Literal["run", "check", "compile"] = "run"
    timeout_seconds: int = Field(default=20, ge=1, le=60)
