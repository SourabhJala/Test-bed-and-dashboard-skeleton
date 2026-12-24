"""Canonical cryptographic algorithm names and alias normalization.

Aligned with Member 3's `names.go` and `policy.yaml` from the `TLS-Sniffer` branch
of `Ayush-Sonwane/CryptoBOM-Guard` so findings from all members normalize consistently.
"""

from __future__ import annotations

import re

ALIASES: dict[str, str] = {
    "md5": "MD5",
    "evpmd5": "MD5",
    "md5init": "MD5",
    "sha1": "SHA-1",
    "evpsha1": "SHA-1",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3256": "SHA3-256",
    "sha3512": "SHA3-512",
    "des": "DES",
    "desecbencrypt": "DES",
    "3des": "3DES",
    "desede": "3DES",
    "tripledes": "3DES",
    "tdes": "3DES",
    "aes": "AES",
    "evpaes128cbc": "AES",
    "evpaes256cbc": "AES",
    "evpaes128gcm": "AES",
    "evpaes256gcm": "AES",
    "rc4": "RC4",
    "arc4": "RC4",
    "chacha20": "CHACHA20",
    "chacha20poly1305": "CHACHA20",
    "null": "NULL",
    "rsa": "RSA",
    "rsageneratekeyex": "RSA",
    "ec": "EC",
    "ecc": "EC",
    "ecdsa": "ECDSA",
    "ed25519": "Ed25519",
    "ecdh": "ECDH",
    "ecdhe": "ECDH",
    "dh": "DH",
    "dhe": "DH",
    "mlkem": "ML-KEM",
    "mldsa": "ML-DSA",
    "tlsv10": "TLSv1.0",
    "tlsv11": "TLSv1.1",
    "tlsv12": "TLSv1.2",
    "tlsv13": "TLSv1.3",
    "tls10": "TLSv1.0",
    "tls11": "TLSv1.1",
    "tls12": "TLSv1.2",
    "tls13": "TLSv1.3",
    "sslv3": "SSLv3",
    "ssl3": "SSLv3",
}

PATTERN_ALIASES: list[tuple[re.Pattern[str], str, int | None]] = [
    (re.compile(r"(?i)^AES[-_ ]?(\d{3})(?:[-_ ].*)?$"), "AES", 1),
    (re.compile(r"(?i)^AES[-_ ](?:GCM|CBC|CTR|CCM|ECB|OFB|CFB).*$"), "AES", None),
    (re.compile(r"(?i)^RSA[-_ ]?(\d{3,4})$"), "RSA", 1),
    (re.compile(r"(?i)^(?:3DES|DESEDE|TDES)[-_ ].*$"), "3DES", None),
    (re.compile(r"(?i)^DES[-_ ](?:CBC|ECB|OFB|CFB).*$"), "DES", None),
    (re.compile(r"(?i)^SHA(\d+)withRSA$"), "RSA", None),
]

TLS_VERSION_RE = re.compile(r"(TLSv1\.[0-3]|SSLv[23])", re.IGNORECASE)
TLS_CIPHER_RE = re.compile(r"(TLS_[A-Z0-9_]+)")


def extract_tls_metadata(algorithm: str, existing_version: str | None = None, existing_cipher: str | None = None) -> tuple[str | None, str | None]:
    """Extract TLS version and cipher suite from algorithm text when not explicitly provided."""
    tls_version = existing_version
    cipher_suite = existing_cipher

    if not tls_version:
        match = TLS_VERSION_RE.search(algorithm)
        if match:
            raw = match.group(1)
            if raw.lower().startswith("tlsv"):
                tls_version = "TLSv" + raw[4:]
            elif raw.lower().startswith("sslv"):
                tls_version = "SSLv" + raw[4:]
            else:
                tls_version = raw

    if not cipher_suite:
        match = TLS_CIPHER_RE.search(algorithm)
        if match:
            cipher_suite = match.group(1)

    return tls_version, cipher_suite


def canonicalize_algorithm(raw: str, key_size: int | None = None) -> tuple[str, int | None]:
    """Normalize an algorithm identifier to the team canonical name and optional key size."""
    trimmed = (raw or "").strip()
    if not trimmed:
        return "UNKNOWN", key_size

    # Keep composite TLS cipher-suite strings intact for display while callers can
    # also inspect `tls_version` and `cipher_suite`.
    if TLS_CIPHER_RE.search(trimmed):
        return trimmed, key_size

    compact = re.sub(r"[\s_\-.]+", "", trimmed).lower()
    if compact in ALIASES:
        canonical = ALIASES[compact]
        inferred_size = key_size
        if inferred_size is None:
            size_match = re.search(r"(128|192|256|512|1024|2048|3072|4096)", trimmed)
            if canonical in {"AES", "RSA"} and size_match:
                inferred_size = int(size_match.group(1))
            elif canonical == "DES":
                inferred_size = 56
            elif canonical == "3DES":
                inferred_size = 168
        return canonical, inferred_size

    for pattern, canonical, size_group in PATTERN_ALIASES:
        match = pattern.match(trimmed)
        if match:
            inferred_size = key_size
            if inferred_size is None and size_group is not None:
                try:
                    inferred_size = int(match.group(size_group))
                except (ValueError, IndexError):
                    pass
            return canonical, inferred_size

    return trimmed, key_size


def algorithm_family(algorithm: str) -> str:
    """Return a clean high-level family name for charts and validation matching."""
    upper = (algorithm or "").upper()
    if "AES_256" in upper or "AES-256" in upper or "AES_128" in upper or "AES-128" in upper or upper == "AES":
        return "AES"
    if "3DES" in upper or "DESEDE" in upper or "TRIPLEDES" in upper:
        return "3DES"
    if re.search(r"(^|[^A-Z0-9])DES([^A-Z0-9]|$)", upper):
        return "DES"
    if "ML-KEM" in upper or "MLKEM" in upper:
        return "ML-KEM"
    if "ML-DSA" in upper or "MLDSA" in upper:
        return "ML-DSA"
    if "CHACHA20" in upper:
        return "CHACHA20"
    if "RC4" in upper or "ARC4" in upper:
        return "RC4"
    if "MD5" in upper:
        return "MD5"
    if "SHA-1" in upper or "SHA1" in upper:
        return "SHA-1"
    if "SHA-256" in upper or "SHA256" in upper:
        return "SHA-256"
    if "SHA-384" in upper or "SHA384" in upper:
        return "SHA-384"
    if "SHA-512" in upper or "SHA512" in upper:
        return "SHA-512"
    if "RSA" in upper:
        return "RSA"
    if "ECDSA" in upper:
        return "ECDSA"
    if "ED25519" in upper:
        return "Ed25519"
    if "ECDH" in upper:
        return "ECDH"
    if re.search(r"(^|[^A-Z0-9])DH([^A-Z0-9]|$)", upper):
        return "DH"
    if "TLSV1.0" in upper:
        return "TLSv1.0"
    if "TLSV1.1" in upper:
        return "TLSv1.1"
    if "TLSV1.2" in upper:
        return "TLSv1.2"
    if "TLSV1.3" in upper:
        return "TLSv1.3"
    if "SSLV3" in upper:
        return "SSLv3"
    if "NULL" in upper:
        return "NULL"
    return algorithm or "UNKNOWN"


def normalize_location_key(location: str) -> str:
    """Normalize filesystem separators and relative prefixes for comparison."""
    loc = (location or "").strip().replace("\\", "/")
    while loc.startswith("./"):
        loc = loc[2:]
    return loc


def split_location(location: str) -> tuple[str, int | None]:
    """Split `path/to/file.py:42` into (`path/to/file.py`, 42), leaving `ip:port` intact."""
    raw = (location or "").strip()
    if ":" not in raw:
        return raw, None
    # Heuristic: if the part before the last colon looks like an IPv4 address or
    # hostname without a path slash/file extension, keep it intact as host:port.
    head, tail = raw.rsplit(":", 1)
    if not tail.isdigit():
        return raw, None
    if "/" not in head and "\\" not in head and ("." not in head or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", head)):
        return raw, None
    if head.lower() == "localhost":
        return raw, None
    return head, int(tail)
