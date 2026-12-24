"""Independent adapter for Member 2's Rust Binary Scanner (`binary-scanner`).

Verified directly from `Ayush-Sonwane/CryptoBOM-Guard` (`main` branch, `binary-scanner/src/main.rs`):
- Language: Rust (`goblin` ELF parser, `serde_json`)
- CLI: `binary-scanner <file>`
- Output: writes `binary_findings.json` in CWD with shape:
  {
    "file": "path/to/binary",
    "is_elf": true,
    "findings": [
      { "category": "symbol" | "byte_pattern", "algorithm": "...", "indicator": "...",
        "confidence": "high" | "medium", "offset": number | null }
    ]
  }
- Important verified compatibility note:
  Current Member 2 `CRYPTO_SYMBOLS` checks `MD5_Init`, `EVP_sha1`, `DES_ecb_encrypt`,
  `RSA_generate_key_ex`, plus byte patterns `AES_SBOX_PREFIX` and `RSA_OID`.
  Member 4's `testbed/binary/crypto_demo.c` links OpenSSL `EVP_md5` and `EVP_aes_128_cbc`,
  so benchmark misses should be reported honestly rather than masked.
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
from app.utils.security import UnsafePathError, is_sensitive_filename, resolve_safe_path, run_safe_subprocess


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class BinaryScannerAdapter(BaseScannerAdapter):
    scanner_id = "binary"
    scanner_name = "Member 2 Binary Scanner"
    member = "Member 2"
    language = "Rust (goblin)"
    repository = "https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/main/binary-scanner"

    def __init__(self, executable_override: str | None = None, timeout: int | None = None) -> None:
        cfg = get_scanner_config()
        self._override = executable_override if executable_override is not None else cfg.binary_bin
        self._timeout = timeout if timeout is not None else cfg.scan_timeout

    def _resolve_binary(self) -> str | None:
        sibling = REPO_ROOT.parent / "CryptoBOM-Guard" / "binary-scanner" / "target" / "release"
        local_candidates = [
            sibling / "binary-scanner",
            sibling / "binary-scanner.exe",
            REPO_ROOT / "bin" / "binary-scanner",
            REPO_ROOT / "bin" / "binary-scanner.exe",
        ]
        return find_executable(self._override, ["binary-scanner", "binary-scanner.exe"], local_candidates)

    def get_status(self) -> AdapterStatus:
        exe = self._resolve_binary()
        available = exe is not None
        reason = (
            f"Found executable at {exe}"
            if available
            else "binary-scanner binary not found on PATH or CRYPTOBOM_BINARY_BIN. Build Member 2's Rust crate first."
        )
        return AdapterStatus(
            id=self.scanner_id,
            name=self.scanner_name,
            member=self.member,
            language=self.language,
            repository=self.repository,
            executable=exe,
            available=available,
            schema_variant="member2-binary-report (file, is_elf, findings[])" if available else None,
            status_reason=reason,
            command_template="binary-scanner <file>",
            install_hint=(
                "git clone https://github.com/Ayush-Sonwane/CryptoBOM-Guard.git && "
                "cd CryptoBOM-Guard/binary-scanner && cargo build --release && "
                "export CRYPTOBOM_BINARY_BIN=$PWD/target/release/binary-scanner"
            ),
            known_notes=[
                "Inspects ELF symbols (MD5_Init, EVP_sha1, DES_ecb_encrypt, RSA_generate_key_ex) and byte patterns (AES S-box, RSA OID).",
                "Compatibility gap: testbed/binary/crypto_demo.c uses OpenSSL EVP_md5() and EVP_aes_128_cbc(), which may not match Member 2's current symbol list.",
                "Never executes target binaries — read-only static inspection only.",
            ],
        )

    def scan(self, target_path: str = "testbed/binary/crypto_demo", **_: Any) -> RawScanResult:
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

        if is_sensitive_filename(resolved_target):
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_path,
                status="failed",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error="Refusing to scan sensitive private key or credential file.",
            )

        if not resolved_target.is_file():
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_path,
                status="failed",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=(
                    f"Binary target file does not exist: {resolved_target}. "
                    "Compile testbed/binary/crypto_demo.c on Linux/WSL2 first."
                ),
            )

        exe = self._resolve_binary()
        if not exe:
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_path,
                status="unavailable",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=(
                    "Member 2 binary-scanner executable is not installed or configured. "
                    "Set CRYPTOBOM_BINARY_BIN to the compiled binary path or import binary_findings.json."
                ),
            )

        with tempfile.TemporaryDirectory(prefix="cryptobom_bin_") as tmpdir:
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
                    error=result.error or f"binary-scanner exited with code {result.returncode}",
                )

            output_file = tmp_path / "binary_findings.json"
            if not output_file.is_file():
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
                    error="binary-scanner exited 0 but did not produce binary_findings.json.",
                )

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
                    error=f"Failed to parse binary_findings.json: {exc}",
                )

            is_elf = bool(raw_payload.get("is_elf")) if isinstance(raw_payload, dict) else False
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
                    "is_elf": is_elf,
                    "schema_variant": "member2-binary-report",
                },
            )
