"""Safe local-only testbed inspection and execution service.

Security guarantees:
- Strict allowlist of the 4 controlled CryptoBOM-Guard testbed targets.
- Never executes arbitrary user-supplied commands or uploaded binaries.
- Uses explicit argument arrays (`shell=False`) with hard timeouts.
- Redacts private keys and credential patterns from captured output.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any

from app.config import TESTBED_DIR, get_scanner_config
from app.utils.security import run_safe_subprocess


def _tool_available(name: str) -> str | None:
    found = shutil.which(name)
    if found and "windowsapps" in found.lower() and name in {"python", "python3"}:
        return None
    return found


def _python_executable() -> str | None:
    return sys.executable or _tool_available("python3") or _tool_available("python")


def list_testbed_targets() -> list[dict[str, Any]]:
    java_dir = TESTBED_DIR / "payment"
    auth_dir = TESTBED_DIR / "auth"
    binary_dir = TESTBED_DIR / "binary"
    tls_dir = TESTBED_DIR / "tls"

    javac = _tool_available("javac")
    java = _tool_available("java")
    python_exe = _python_executable()
    gcc = _tool_available("gcc")
    openssl = _tool_available("openssl")
    nm = _tool_available("nm")

    binary_exe = binary_dir / "crypto_demo"
    java_class = java_dir / "payment" / "CryptoDemo.class"
    cert_exists = (tls_dir / "cert.pem").is_file()

    return [
        {
            "id": "payment",
            "name": "Java Payment Testbed",
            "owner": "Member 1 Target (AST)",
            "service": "payment",
            "path": "testbed/payment/CryptoDemo.java",
            "intentionally_vulnerable": True,
            "environment_label": "Local Educational Testbed Only",
            "algorithms": ["DES (56-bit, ECB)", "RSA (1024-bit, PKCS#1 v1.5)"],
            "expected_findings": [
                {"source": "ast", "algorithm": "DES", "key_size": 56, "location": "testbed/payment/CryptoDemo.java:56"},
                {"source": "ast", "algorithm": "RSA", "key_size": 1024, "location": "testbed/payment/CryptoDemo.java:80"},
            ],
            "exists": (java_dir / "CryptoDemo.java").is_file(),
            "compiled": java_class.is_file(),
            "ready": bool(javac and java and (java_dir / "CryptoDemo.java").is_file()),
            "required_tools": {"javac": bool(javac), "java": bool(java)},
            "supported_actions": ["check", "compile", "run"],
            "commands": [
                "cd testbed/payment",
                "javac -d . CryptoDemo.java",
                "java payment.CryptoDemo",
            ],
            "summary": "Demonstrates weak DES-56/ECB encryption and 1024-bit RSA key generation via standard Java JCA APIs.",
        },
        {
            "id": "auth",
            "name": "Python Authentication Testbed",
            "owner": "Member 1 Target (AST)",
            "service": "auth",
            "path": "testbed/auth/app.py",
            "intentionally_vulnerable": True,
            "environment_label": "Local Educational Testbed Only",
            "algorithms": ["MD5 (128-bit digest)", "SHA-1 (160-bit digest)"],
            "expected_findings": [
                {"source": "ast", "algorithm": "MD5", "key_size": None, "location": "testbed/auth/app.py:26"},
                {"source": "ast", "algorithm": "SHA-1", "key_size": None, "location": "testbed/auth/app.py:38"},
            ],
            "exists": (auth_dir / "app.py").is_file(),
            "compiled": True,
            "ready": bool(python_exe and (auth_dir / "app.py").is_file()),
            "required_tools": {"python": bool(python_exe)},
            "supported_actions": ["check", "run"],
            "commands": [
                "cd testbed/auth",
                "python3 app.py",
            ],
            "summary": "Demonstrates unsalted MD5 and SHA-1 password hashing with local-only sample credentials.",
        },
        {
            "id": "binary",
            "name": "C / OpenSSL ELF Binary",
            "owner": "Member 2 Target (Binary)",
            "service": "binary-demo",
            "path": "testbed/binary/crypto_demo.c",
            "intentionally_vulnerable": True,
            "environment_label": "Local Educational Testbed Only",
            "algorithms": ["OpenSSL EVP_md5", "OpenSSL EVP_aes_128_cbc"],
            "expected_findings": [
                {"source": "binary", "algorithm": "MD5", "key_size": None, "location": "testbed/binary/crypto_demo.c:44"},
                {"source": "binary", "algorithm": "AES", "key_size": 128, "location": "testbed/binary/crypto_demo.c:81"},
            ],
            "exists": (binary_dir / "crypto_demo.c").is_file(),
            "compiled": binary_exe.is_file(),
            "ready": bool(gcc and (binary_dir / "crypto_demo.c").is_file()),
            "required_tools": {"gcc": bool(gcc), "nm": bool(nm)},
            "supported_actions": ["check", "compile", "run"],
            "commands": [
                "cd testbed/binary",
                "gcc -Wall -Wextra -O2 crypto_demo.c -o crypto_demo -lcrypto",
                "./crypto_demo",
                "nm -D crypto_demo | grep -E \"EVP_md5|EVP_aes_128_cbc\"",
            ],
            "summary": "Real OpenSSL EVP_md5() and EVP_aes_128_cbc() C target compiled into a Linux ELF executable.",
            "compatibility_note": "Member 2's current binary-scanner checks MD5_Init/EVP_sha1/DES_ecb_encrypt/RSA_generate_key_ex and AES/RSA byte patterns; EVP_md5 and EVP_aes_128_cbc are documented as a current detection gap.",
        },
        {
            "id": "tls",
            "name": "TLS 1.2 / 1.3 Test Server",
            "owner": "Member 3 Target (Go TLS Sniffer)",
            "service": "localhost:4433",
            "path": "testbed/tls/start-tls-server.sh",
            "intentionally_vulnerable": False,
            "environment_label": "Local Loopback Test Server (Port 4433)",
            "algorithms": ["TLSv1.2", "TLSv1.3", "RSA-2048 self-signed cert"],
            "expected_findings": [],
            "exists": (tls_dir / "start-tls-server.sh").is_file(),
            "compiled": cert_exists,
            "ready": bool(openssl and (tls_dir / "start-tls-server.sh").is_file()),
            "required_tools": {"openssl": bool(openssl)},
            "supported_actions": ["check"],
            "commands": [
                "cd testbed/tls",
                "chmod +x start-tls-server.sh",
                "./start-tls-server.sh",
                "echo | openssl s_client -connect localhost:4433 -tls1_2",
                "echo | openssl s_client -connect localhost:4433 -tls1_3",
            ],
            "summary": "OpenSSL s_server on port 4433 (private key is never exposed by API responses).",
            "certificate_present": cert_exists,
        },
    ]


def run_testbed_target(target_id: str, action: str = "run", timeout_seconds: int | None = None) -> dict[str, Any]:
    timeout = timeout_seconds or get_scanner_config().testbed_timeout
    timeout = max(1, min(int(timeout), 60))

    targets = {t["id"]: t for t in list_testbed_targets()}
    if target_id not in targets:
        return {
            "target_id": target_id,
            "action": action,
            "status": "error",
            "error": f"Unknown testbed target '{target_id}'. Allowed targets: payment, auth, binary, tls.",
        }

    meta = targets[target_id]
    if action not in meta["supported_actions"]:
        return {
            "target_id": target_id,
            "action": action,
            "status": "error",
            "error": f"Action '{action}' is not permitted for target '{target_id}'. Allowed: {meta['supported_actions']}.",
        }

    if action == "check":
        return {
            "target_id": target_id,
            "action": "check",
            "status": "ok",
            "ready": meta["ready"],
            "exists": meta["exists"],
            "compiled": meta["compiled"],
            "required_tools": meta["required_tools"],
            "stdout": f"Checked '{target_id}': exists={meta['exists']}, ready={meta['ready']}, tools={meta['required_tools']}",
            "stderr": "",
            "duration_ms": 0,
        }

    if target_id == "auth":
        py_exe = _python_executable()
        if not py_exe:
            return {"target_id": target_id, "action": action, "status": "unavailable", "error": "Python is not installed."}
        res = run_safe_subprocess([py_exe, "app.py"], cwd=TESTBED_DIR / "auth", timeout=timeout)
        return _format_result(target_id, action, res)

    if target_id == "payment":
        pay_dir = TESTBED_DIR / "payment"
        if action == "compile":
            javac = _tool_available("javac")
            if not javac:
                return {"target_id": target_id, "action": action, "status": "unavailable", "error": "javac (OpenJDK) is not installed."}
            res = run_safe_subprocess([javac, "-d", ".", "CryptoDemo.java"], cwd=pay_dir, timeout=timeout)
            return _format_result(target_id, action, res)
        java = _tool_available("java")
        if not java:
            return {"target_id": target_id, "action": action, "status": "unavailable", "error": "java (OpenJDK) is not installed."}
        if not (pay_dir / "payment" / "CryptoDemo.class").is_file():
            return {
                "target_id": target_id,
                "action": action,
                "status": "failed",
                "error": "CryptoDemo is not compiled yet. Run the 'compile' action first.",
            }
        res = run_safe_subprocess([java, "payment.CryptoDemo"], cwd=pay_dir, timeout=timeout)
        return _format_result(target_id, action, res)

    if target_id == "binary":
        bin_dir = TESTBED_DIR / "binary"
        exe = bin_dir / "crypto_demo"
        if action == "compile":
            gcc = _tool_available("gcc")
            if not gcc:
                return {"target_id": target_id, "action": action, "status": "unavailable", "error": "gcc is not installed. Use Ubuntu/WSL2 with build-essential and libssl-dev."}
            res = run_safe_subprocess([gcc, "-Wall", "-Wextra", "-O2", "crypto_demo.c", "-o", "crypto_demo", "-lcrypto"], cwd=bin_dir, timeout=timeout)
            return _format_result(target_id, action, res)
        if not exe.is_file():
            return {
                "target_id": target_id,
                "action": action,
                "status": "failed",
                "error": "crypto_demo ELF binary is not compiled yet. Compile on Linux/WSL2 first.",
            }
        res = run_safe_subprocess([str(exe)], cwd=bin_dir, timeout=timeout)
        return _format_result(target_id, action, res)

    return {"target_id": target_id, "action": action, "status": "unavailable", "error": "TLS server must be started in its own terminal via testbed/tls/start-tls-server.sh."}


def _format_result(target_id: str, action: str, res: Any) -> dict[str, Any]:
    if res.timed_out:
        status = "timed_out"
    elif res.error or res.returncode != 0:
        status = "failed"
    else:
        status = "completed"
    return {
        "target_id": target_id,
        "action": action,
        "status": status,
        "command": res.command,
        "returncode": res.returncode,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "duration_ms": res.duration_ms,
        "error": res.error,
    }
