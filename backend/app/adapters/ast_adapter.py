"""Independent adapter for Member 1's Rust AST Scanner (`ast-scanner`).

Verified directly from `Ayush-Sonwane/CryptoBOM-Guard`:
- `main` branch (`ast-scanner/src/main.rs`):
  - Language: Rust (tree-sitter, tree-sitter-python, tree-sitter-java)
  - CLI: `ast-scanner <folder-or-file>`
  - Output: writes `ast_findings.json` in CWD with array of:
    { file, service, language, line, category, algorithm, mode, padding, key_size, indicator }
- `TLS-Sniffer` branch (`ast-scanner/src/main.rs`):
  - Language: Rust (tree-sitter-python)
  - CLI: `ast-scanner <path-to-dir> -o ast_findings.json` (or stdout)
  - Output: frozen 6-field schema:
    { source, algorithm, key_size, location, service, confidence }
"""

from __future__ import annotations

import json
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.adapters.base import AdapterStatus, BaseScannerAdapter, RawScanResult, find_executable
from app.config import REPO_ROOT, get_scanner_config
from app.utils.security import UnsafePathError, resolve_safe_path, run_safe_subprocess


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _detect_schema_variant(raw_payload: Any) -> str:
    if isinstance(raw_payload, list) and raw_payload:
        first = raw_payload[0]
        if isinstance(first, dict):
            if "indicator" in first and "line" in first:
                return "member1-main-extended"
            if "source" in first and "location" in first and "confidence" in first:
                return "frozen-6-field"
    return "unknown"


class AstScannerAdapter(BaseScannerAdapter):
    scanner_id = "ast"
    scanner_name = "Member 1 AST Scanner"
    member = "Member 1"
    language = "Rust (tree-sitter)"
    repository = "https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/main/ast-scanner"

    def __init__(self, executable_override: str | None = None, timeout: int | None = None) -> None:
        cfg = get_scanner_config()
        self._override = executable_override if executable_override is not None else cfg.ast_bin
        self._timeout = timeout if timeout is not None else cfg.scan_timeout

    def _resolve_binary(self) -> str | None:
        sibling = REPO_ROOT.parent / "CryptoBOM-Guard" / "ast-scanner" / "target" / "release"
        local_candidates = [
            sibling / "ast-scanner",
            sibling / "ast-scanner.exe",
            REPO_ROOT / "bin" / "ast-scanner",
            REPO_ROOT / "bin" / "ast-scanner.exe",
        ]
        return find_executable(self._override, ["ast-scanner", "ast-scanner.exe"], local_candidates)

    def get_status(self) -> AdapterStatus:
        exe = self._resolve_binary()
        available = exe is not None
        reason = (
            f"Found executable at {exe}"
            if available
            else "ast-scanner binary not found on PATH or CRYPTOBOM_AST_BIN. Build Member 1's Rust crate first."
        )
        return AdapterStatus(
            id=self.scanner_id,
            name=self.scanner_name,
            member=self.member,
            language=self.language,
            repository=self.repository,
            executable=exe,
            available=available,
            schema_variant="supports member1-main (Py+Java) & TLS-Sniffer 6-field" if available else None,
            status_reason=reason,
            command_template="ast-scanner <folder-or-file>",
            install_hint=(
                "git clone https://github.com/Ayush-Sonwane/CryptoBOM-Guard.git && "
                "cd CryptoBOM-Guard/ast-scanner && cargo build --release && "
                "export CRYPTOBOM_AST_BIN=$PWD/target/release/ast-scanner"
            ),
            known_notes=[
                "Main branch binary scans .py and .java files and writes ast_findings.json in CWD.",
                "TLS-Sniffer branch binary accepts `-o ast_findings.json` and emits the frozen 6-field schema.",
                "Adapter executes inside an isolated temporary directory so output files never collide.",
            ],
        )

    def scan(self, target_path: str = "testbed", **_: Any) -> RawScanResult:
        started_at = _utc_now()
        t0 = time.monotonic()

        try:
            resolved_target = resolve_safe_path(target_path)
        except UnsafePathError as exc:
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_path,
                status="failed",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=str(exc),
            )

        if not resolved_target.exists():
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_path,
                status="failed",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=f"Target path does not exist: {resolved_target}",
            )

        exe = self._resolve_binary()
        if not exe:
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=str(resolved_target),
                status="unavailable",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=(
                    "Member 1 ast-scanner executable is not installed or configured. "
                    "Set CRYPTOBOM_AST_BIN to the compiled binary path or import ast_findings.json."
                ),
            )

        with tempfile.TemporaryDirectory(prefix="cryptobom_ast_") as tmpdir:
            tmp_path = Path(tmpdir)
            cmd = [exe, str(resolved_target)]
            result = run_safe_subprocess(cmd, cwd=tmp_path, timeout=self._timeout)

            if result.timed_out:
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_path,
                    status="timed_out",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=result.duration_ms,
                    command=cmd,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    error=result.error,
                )

            if result.error or result.returncode != 0:
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_path,
                    status="failed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=result.duration_ms,
                    command=cmd,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    error=result.error or f"ast-scanner exited with code {result.returncode}",
                )

            # Member 1 main branch writes `ast_findings.json` into CWD.
            # TLS-Sniffer branch prints JSON array to stdout when `-o` is omitted.
            output_file = tmp_path / "ast_findings.json"
            raw_payload: Any = None
            parse_source = "file"
            if output_file.is_file():
                try:
                    raw_payload = json.loads(output_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    return RawScanResult(
                        scanner_id=self.scanner_id,
                        scanner_name=self.scanner_name,
                        target=target_path,
                        status="failed",
                        started_at=started_at,
                        finished_at=_utc_now(),
                        duration_ms=result.duration_ms,
                        command=cmd,
                        stdout=result.stdout,
                        stderr=result.stderr,
                        error=f"Failed to parse ast_findings.json: {exc}",
                    )
            else:
                parse_source = "stdout"
                try:
                    raw_payload = json.loads(result.stdout)
                except json.JSONDecodeError:
                    return RawScanResult(
                        scanner_id=self.scanner_id,
                        scanner_name=self.scanner_name,
                        target=target_path,
                        status="failed",
                        started_at=started_at,
                        finished_at=_utc_now(),
                        duration_ms=result.duration_ms,
                        command=cmd,
                        stdout=result.stdout,
                        stderr=result.stderr,
                        error="ast-scanner exited 0 but neither ast_findings.json nor valid JSON stdout was produced.",
                    )

            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_path,
                status="completed",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=result.duration_ms,
                raw_payload=raw_payload,
                command=cmd,
                stdout=result.stdout,
                stderr=result.stderr,
                metadata={
                    "parse_source": parse_source,
                    "schema_variant": _detect_schema_variant(raw_payload),
                },
            )
