"""Independent adapter for Member 3's Go TLS Sniffer (`tls-sniffer`).

Verified directly from `Ayush-Sonwane/CryptoBOM-Guard` (`TLS-Sniffer` branch, `main.go` & `output.go`):
- Language: Go (`gopacket` + `libpcap`)
- Offline CLI: `tls-sniffer -r <capture.pcap> -port <port> -o <output.json>` (no root required)
- Live CLI:    `tls-sniffer -i <iface> -port <port> -o <output.json>` (requires root or CAP_NET_RAW/CAP_NET_ADMIN)
- Output: frozen 6-field schema array:
  [{ "source": "tls", "algorithm": "...", "key_size": int|null, "location": "ip:port", "service": str|null, "confidence": "high|medium|low" }]
"""

from __future__ import annotations

import json
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.adapters.base import AdapterStatus, BaseScannerAdapter, RawScanResult, find_executable
from app.config import REPO_ROOT, get_scanner_config
from app.utils.security import UnsafePathError, resolve_safe_path, run_safe_subprocess

_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,32}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TlsSnifferAdapter(BaseScannerAdapter):
    scanner_id = "tls"
    scanner_name = "Member 3 TLS Sniffer"
    member = "Member 3"
    language = "Go (gopacket / libpcap)"
    repository = "https://github.com/Ayush-Sonwane/CryptoBOM-Guard/tree/TLS-Sniffer"

    def __init__(self, executable_override: str | None = None, timeout: int | None = None) -> None:
        cfg = get_scanner_config()
        self._override = executable_override if executable_override is not None else cfg.tls_bin
        self._timeout = timeout if timeout is not None else cfg.scan_timeout

    def _resolve_binary(self) -> str | None:
        sibling = REPO_ROOT.parent / "CryptoBOM-Guard"
        local_candidates = [
            sibling / "tls-sniffer",
            sibling / "tls-sniffer.exe",
            REPO_ROOT / "bin" / "tls-sniffer",
            REPO_ROOT / "bin" / "tls-sniffer.exe",
        ]
        return find_executable(self._override, ["tls-sniffer", "tls-sniffer.exe"], local_candidates)

    def get_status(self) -> AdapterStatus:
        exe = self._resolve_binary()
        available = exe is not None
        reason = (
            f"Found executable at {exe}"
            if available
            else "tls-sniffer binary not found on PATH or CRYPTOBOM_TLS_BIN. Build Member 3's Go TLS-Sniffer branch first."
        )
        return AdapterStatus(
            id=self.scanner_id,
            name=self.scanner_name,
            member=self.member,
            language=self.language,
            repository=self.repository,
            executable=exe,
            available=available,
            schema_variant="frozen-6-field (decomposed TLS primitives)" if available else None,
            status_reason=reason,
            command_template="tls-sniffer -r <capture.pcap> -port <port> -o tls_findings.json",
            install_hint=(
                "git clone -b TLS-Sniffer https://github.com/Ayush-Sonwane/CryptoBOM-Guard.git && "
                "cd CryptoBOM-Guard && go build -o tls-sniffer . && "
                "export CRYPTOBOM_TLS_BIN=$PWD/tls-sniffer"
            ),
            known_notes=[
                "Offline PCAP replay (-r) requires no elevated privileges.",
                "Live capture (-i lo -port 4433) requires root or CAP_NET_RAW/CAP_NET_ADMIN on Linux/WSL2.",
                "TLS 1.3 leaf certificates are encrypted and cannot be passively inspected.",
                "Emits decomposed findings: TLS version, KEX, leaf cert (TLS <= 1.2), bulk cipher, and hash/MAC/PRF.",
            ],
        )

    def scan(
        self,
        mode: str = "pcap",
        pcap_path: str | None = None,
        interface: str = "lo",
        port: int = 4433,
        duration_seconds: int = 5,
        **_: Any,
    ) -> RawScanResult:
        started_at = _utc_now()
        t0 = time.monotonic()

        if port < 1 or port > 65535:
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=f"port:{port}",
                status="failed",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=f"Invalid port {port}: must be between 1 and 65535.",
            )

        target_label = f"{interface}:{port}" if mode == "live" else f"{pcap_path or '(missing pcap)'}:{port}"
        exe = self._resolve_binary()

        if mode == "pcap":
            if not pcap_path:
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_label,
                    status="failed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error="pcap_path is required when mode='pcap'.",
                )
            try:
                resolved_pcap = resolve_safe_path(pcap_path)
            except UnsafePathError as exc:
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_label,
                    status="failed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=str(exc),
                )
            if not resolved_pcap.is_file():
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_label,
                    status="failed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=f"PCAP file does not exist: {resolved_pcap}",
                )
        else:
            if not _IFACE_RE.fullmatch(interface or ""):
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_label,
                    status="failed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    error=f"Invalid network interface name: {interface!r}",
                )

        if not exe:
            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_label,
                status="unavailable",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=int((time.monotonic() - t0) * 1000),
                error=(
                    "Member 3 tls-sniffer executable is not installed or configured. "
                    "Set CRYPTOBOM_TLS_BIN to the compiled Go binary or import tls_findings.json."
                ),
            )

        with tempfile.TemporaryDirectory(prefix="cryptobom_tls_") as tmpdir:
            output_file = Path(tmpdir) / "tls_findings.json"
            if mode == "pcap":
                cmd = [exe, "-r", str(resolved_pcap), "-port", str(port), "-o", str(output_file)]
                run_timeout = self._timeout
            else:
                cmd = [exe, "-i", interface, "-port", str(port), "-o", str(output_file)]
                run_timeout = max(1, min(int(duration_seconds), 30))

            result = run_safe_subprocess(cmd, cwd=Path(tmpdir), timeout=run_timeout)

            raw_payload: Any = None
            if output_file.is_file():
                try:
                    raw_payload = json.loads(output_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    raw_payload = None

            if mode == "live" and result.timed_out and raw_payload is not None:
                # Live capture is bounded by duration_seconds; treat flushed output as completed.
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_label,
                    status="completed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=result.duration_ms,
                    raw_payload=raw_payload,
                    command=cmd,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    metadata={"mode": "live", "port": port, "interface": interface, "schema_variant": "frozen-6-field"},
                )

            if result.timed_out:
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_label,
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
                    target=target_label,
                    status="failed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=result.duration_ms,
                    command=cmd,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    error=result.error or f"tls-sniffer exited with code {result.returncode}",
                )

            if raw_payload is None:
                return RawScanResult(
                    scanner_id=self.scanner_id,
                    scanner_name=self.scanner_name,
                    target=target_label,
                    status="failed",
                    started_at=started_at,
                    finished_at=_utc_now(),
                    duration_ms=result.duration_ms,
                    command=cmd,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    error="tls-sniffer exited 0 but did not write valid JSON to tls_findings.json.",
                )

            return RawScanResult(
                scanner_id=self.scanner_id,
                scanner_name=self.scanner_name,
                target=target_label,
                status="completed",
                started_at=started_at,
                finished_at=_utc_now(),
                duration_ms=result.duration_ms,
                raw_payload=raw_payload,
                command=cmd,
                stdout=result.stdout,
                stderr=result.stderr,
                metadata={"mode": mode, "port": port, "schema_variant": "frozen-6-field"},
            )
