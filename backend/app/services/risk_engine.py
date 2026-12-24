"""Policy-driven cryptographic risk scoring engine.

Mirrors Member 3's `policy.yaml` rules from `Ayush-Sonwane/CryptoBOM-Guard`
(`TLS-Sniffer` branch) with top-to-bottom first-match-wins evaluation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.utils.crypto_names import canonicalize_algorithm, extract_tls_metadata

_PASSWORD_PATH_RE = re.compile(r"(?i)(^|[/\\._-])(password|passwd|pwd|auth|login)($|[/\\._:-])")


@dataclass(frozen=True)
class RiskAssessment:
    severity: str  # "critical" | "high" | "medium" | "low" | "safe"
    reason: str
    replacement: str
    rule_name: str


def _extract_tls_cipher_risk(algorithm: str, key_size: int | None, location: str) -> RiskAssessment | None:
    """Handle composite TLS suite strings such as `TLSv1.3 TLS_AES_256_GCM_SHA384`."""
    upper = algorithm.upper()
    if "RC4" in upper:
        return RiskAssessment(
            "critical",
            "RC4 is cryptographically broken due to severe keystream biases and recovery attacks.",
            "Use AES-256-GCM or ChaCha20-Poly1305.",
            "broken-rc4",
        )
    if "EXPORT" in upper or re.search(r"(^|[_ ])NULL($|[_ ])", upper):
        return RiskAssessment(
            "critical",
            "NULL/EXPORT cipher suite offers no meaningful confidentiality protection.",
            "Disable NULL/EXPORT suites and use AES-256-GCM or ChaCha20-Poly1305.",
            "broken-null",
        )
    if "SSLV3" in upper or "SSL3" in upper:
        return RiskAssessment(
            "critical",
            "SSLv3 is deprecated and vulnerable to POODLE attacks.",
            "Upgrade to TLS 1.3.",
            "broken-sslv3",
        )
    if "3DES" in upper or "DES_EDE" in upper:
        return RiskAssessment(
            "high",
            "3DES is a deprecated 64-bit block cipher vulnerable to Sweet32 attacks.",
            "Disable 3DES and enforce AES-256-GCM or ChaCha20-Poly1305.",
            "high-3des",
        )
    if re.search(r"(^|[^A-Z0-9])DES([^A-Z0-9]|$)", upper):
        return RiskAssessment(
            "critical",
            "DES uses only a 56-bit key and can be brute-forced trivially.",
            "Use AES-256-GCM.",
            "critical-des",
        )
    if "TLSV1.0" in upper or "TLSV1.1" in upper:
        return RiskAssessment(
            "high",
            "TLSv1.0 and TLSv1.1 are deprecated and vulnerable to known protocol attacks.",
            "Upgrade to TLS 1.3 (minimum TLS 1.2 with AEAD).",
            "high-old-tls",
        )
    if "AES_256" in upper or ("CHACHA20" in upper):
        if "TLSV1.3" in upper or "TLSV1.2" in upper:
            return RiskAssessment(
                "safe",
                "Modern TLS protocol with strong 256-bit AEAD cipher suite.",
                "No change required.",
                "safe-modern-tls-aead",
            )
    if "AES_128" in upper:
        return RiskAssessment(
            "low",
            "AES-128 provides strong classical security with a smaller margin against Grover's algorithm.",
            "Prefer AES-256-GCM for long-term data protection.",
            "low-aes-lt-256",
        )
    if "SHA1" in upper or re.search(r"_SHA($|\s)", upper):
        return RiskAssessment(
            "high",
            "SHA-1 MAC/digest in TLS cipher suite is deprecated and collision-prone.",
            "Use SHA-256 or SHA-384 AEAD cipher suites.",
            "high-weak-hash",
        )
    return None


def score_finding(algorithm: str, key_size: int | None, location: str = "") -> RiskAssessment:
    """Evaluate a finding using Member 3's policy.yaml rules (first match wins)."""
    tls_version, cipher_suite = extract_tls_metadata(algorithm)
    if cipher_suite:
        composite = _extract_tls_cipher_risk(algorithm, key_size, location)
        if composite is not None:
            return composite

    canonical, eff_key_size = canonicalize_algorithm(algorithm, key_size)
    if canonical in {"UNKNOWN"} and tls_version:
        canonical = tls_version

    # 1. Context-specific password hashing rule before generic MD5/SHA-1 rule.
    if canonical in {"MD5", "SHA-1"} and _PASSWORD_PATH_RE.search(location or ""):
        return RiskAssessment(
            "high",
            "MD5 and SHA-1 are unsafe for password hashing because they allow fast brute-force attacks.",
            "Use Argon2id, bcrypt, or scrypt for password hashing.",
            "password-hash-weak",
        )

    # 2. Critical
    if canonical == "RC4":
        return RiskAssessment(
            "critical",
            "RC4 is cryptographically broken due to severe keystream biases and recovery attacks.",
            "Use AES-256-GCM or ChaCha20-Poly1305.",
            "broken-rc4",
        )
    if canonical == "NULL":
        return RiskAssessment(
            "critical",
            "NULL cipher provides no encryption and sends traffic in plaintext.",
            "Use AES-256-GCM.",
            "broken-null",
        )
    if canonical == "SSLv3":
        return RiskAssessment(
            "critical",
            "SSLv3 is deprecated and vulnerable to POODLE attacks.",
            "Upgrade to TLS 1.3.",
            "broken-sslv3",
        )
    if canonical == "DES":
        return RiskAssessment(
            "critical",
            "DES uses only a 56-bit key and can be brute-forced trivially.",
            "Use AES-256-GCM.",
            "critical-des",
        )
    if canonical == "RSA" and eff_key_size is not None and eff_key_size < 2048:
        return RiskAssessment(
            "critical",
            f"RSA key size ({eff_key_size} bits) is smaller than 2048 bits.",
            "Upgrade to RSA-3072 immediately, then plan migration to ML-KEM / ML-DSA.",
            "critical-rsa-short",
        )

    # 3. High
    if canonical in {"MD5", "SHA-1"}:
        return RiskAssessment(
            "high",
            "MD5 and SHA-1 are vulnerable to practical collision attacks.",
            "Use SHA-256 or SHA-3.",
            "high-weak-hash",
        )
    if canonical == "3DES":
        return RiskAssessment(
            "high",
            "3DES is a deprecated 64-bit block cipher vulnerable to Sweet32 attacks.",
            "Use AES-256-GCM.",
            "high-3des",
        )
    if canonical in {"TLSv1.0", "TLSv1.1"}:
        return RiskAssessment(
            "high",
            "TLSv1.0 and TLSv1.1 are deprecated and vulnerable to known protocol attacks.",
            "Upgrade to TLS 1.3.",
            "high-old-tls",
        )

    # 4. Medium (quantum-vulnerable classical public-key)
    if canonical == "RSA":
        if eff_key_size is not None and eff_key_size >= 2048:
            return RiskAssessment(
                "medium",
                "RSA is vulnerable to quantum computers running Shor's algorithm.",
                "Use RSA-3072 now; plan migration to ML-KEM (FIPS 203) / ML-DSA (FIPS 204).",
                "medium-rsa-ge-2048",
            )
        return RiskAssessment(
            "medium",
            "RSA is quantum-vulnerable and the key size is unknown; verify it is at least 2048 bits.",
            "Use RSA-3072 now; plan migration to ML-KEM (FIPS 203) / ML-DSA (FIPS 204).",
            "medium-rsa-unknown-size",
        )
    if canonical in {"ECDSA", "Ed25519", "EC"}:
        return RiskAssessment(
            "medium",
            "Elliptic-curve signature/key algorithms are vulnerable to quantum computers.",
            "Plan migration to ML-DSA (FIPS 204).",
            "medium-pq-signature",
        )
    if canonical in {"ECDH", "DH"}:
        return RiskAssessment(
            "medium",
            "Classical key exchange is quantum-vulnerable (harvest-now, decrypt-later risk).",
            "Plan migration to ML-KEM (FIPS 203).",
            "medium-pq-kex",
        )

    # 5. Low
    if canonical == "AES":
        if eff_key_size is not None and eff_key_size < 256:
            return RiskAssessment(
                "low",
                f"AES with a {eff_key_size}-bit key offers a smaller margin against Grover's algorithm.",
                "Prefer AES-256 for long-term data protection.",
                "low-aes-lt-256",
            )
        if eff_key_size is None:
            return RiskAssessment(
                "low",
                "AES key size is unknown and may be 128-bit.",
                "Verify key size and prefer AES-256 for long-term data protection.",
                "low-aes-unknown-size",
            )
        return RiskAssessment(
            "safe",
            "AES-256 is a strong quantum-resistant symmetric cipher.",
            "No change required.",
            "safe-aes-256",
        )

    # 6. Safe
    if canonical in {"SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512"}:
        return RiskAssessment(
            "safe",
            "Strong cryptographic hash algorithm.",
            "No change required.",
            "safe-hashes",
        )
    if canonical == "CHACHA20":
        return RiskAssessment(
            "safe",
            "ChaCha20 (256-bit) is a strong quantum-resistant symmetric cipher.",
            "No change required.",
            "safe-chacha20",
        )
    if canonical in {"ML-KEM", "ML-DSA"}:
        return RiskAssessment(
            "safe",
            "NIST-standardized post-quantum cryptographic algorithm.",
            "No change required.",
            "safe-pqc",
        )
    if canonical in {"TLSv1.2", "TLSv1.3"}:
        return RiskAssessment(
            "safe",
            "Modern supported TLS protocol version.",
            "No change required.",
            "safe-modern-tls",
        )

    return RiskAssessment(
        "medium",
        "Unknown algorithm; no matching rule found in policy.",
        "Review with the security team and classify explicitly.",
        "default",
    )
