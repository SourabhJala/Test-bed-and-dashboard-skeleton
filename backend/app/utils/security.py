"""Security controls for safe subprocess execution, path validation, and secret redaction."""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from app.config import get_allowed_roots

# Patterns redacted from subprocess logs and API responses.
_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED PRIVATE KEY]",
    ),
    (
        re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*(['\"]?)[^\s,'\";]{4,}\2"),
        r"\1=[REDACTED]",
    ),
]


class UnsafePathError(ValueError):
    """Raised when a user-supplied path escapes allowed workspace directories."""


@dataclass
class CommandResult:
    command: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    error: str | None = None


def resolve_safe_path(user_path: str, *, allowed_roots: list[Path] | None = None, base_dir: Path | None = None) -> Path:
    """Resolve a user-supplied path and ensure it stays within allowed roots.

    Rejects null bytes, empty paths, and directory traversal outside allowed roots.
    """
    if not user_path or not isinstance(user_path, str):
        raise UnsafePathError("Path must be a non-empty string.")
    if "\x00" in user_path:
        raise UnsafePathError("Path contains forbidden null byte.")

    candidate = Path(user_path.strip())
    if not candidate.is_absolute():
        root = base_dir if base_dir is not None else (get_allowed_roots()[0])
        candidate = root / candidate

    resolved = candidate.resolve()
    roots = allowed_roots if allowed_roots is not None else get_allowed_roots()
    for allowed in roots:
        allowed_resolved = allowed.resolve()
        try:
            resolved.relative_to(allowed_resolved)
            return resolved
        except ValueError:
            continue

    raise UnsafePathError(f"Path '{user_path}' is outside the permitted CryptoBOM-Guard workspace roots.")


def redact_sensitive_text(text: str) -> str:
    """Remove private keys and credential-like values before returning logs."""
    result = text or ""
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def is_sensitive_filename(path: Path) -> bool:
    """Return True if a file looks like a private key or credential store."""
    name = path.name.lower()
    if name in {"key.pem", "id_rsa", "id_ed25519", ".env"}:
        return True
    if name.endswith((".key", ".pfx", ".p12", ".jks")):
        return True
    return False


def run_safe_subprocess(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 30,
    env: dict[str, str] | None = None,
    max_output_chars: int = 50_000,
) -> CommandResult:
    """Execute a subprocess safely using an explicit argument array (never shell=True)."""
    if not args or not all(isinstance(a, str) for a in args):
        raise ValueError("Subprocess arguments must be a non-empty list of strings.")

    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    start = time.monotonic()
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            env=merged_env,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
        duration_ms = int((time.monotonic() - start) * 1000)
        stdout = redact_sensitive_text(proc.stdout or "")[:max_output_chars]
        stderr = redact_sensitive_text(proc.stderr or "")[:max_output_chars]
        return CommandResult(
            command=list(args),
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
        )
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.monotonic() - start) * 1000)
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandResult(
            command=list(args),
            returncode=None,
            stdout=redact_sensitive_text(out)[:max_output_chars],
            stderr=redact_sensitive_text(err)[:max_output_chars],
            duration_ms=duration_ms,
            timed_out=True,
            error=f"Execution timed out after {timeout}s.",
        )
    except FileNotFoundError:
        duration_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            command=list(args),
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=duration_ms,
            error=f"Executable not found: {args[0]}",
        )
    except OSError as exc:
        duration_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            command=list(args),
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=duration_ms,
            error=f"OS error executing command: {exc}",
        )
