"""
CryptoBOM-Guard: Authentication Service Weak Hashing Testbed

SECURITY WARNING:
This module intentionally uses broken cryptographic hash functions (MD5 and SHA-1)
for password storage and verification in a local security testbed.
It is designed so Member 1's Tree-sitter AST scanner detects `hashlib.md5(...)`
and `hashlib.sha1(...)` calls.
NEVER use MD5 or SHA-1 for real authentication or production credentials.
"""

import hashlib
import hmac
from typing import Dict, Tuple


def hash_password_md5(password: str) -> str:
    """
    Hash a password using MD5 (INSECURE - 128-bit digest).

    Why insecure:
    - MD5 is cryptographically broken with practical chosen-prefix collision attacks.
    - Unsalted fast hashes allow billions of guesses per second on consumer GPUs
      and trivial lookup via precomputed rainbow tables.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def hash_password_sha1(password: str) -> str:
    """
    Hash a password using SHA-1 (INSECURE - 160-bit digest).

    Why insecure:
    - SHA-1 has demonstrated collision attacks (SHAttered) and is deprecated by NIST.
    - Like MD5, raw SHA-1 lacks memory-hardness and work-factor tuning required for
      password storage (use Argon2id, bcrypt, or scrypt in production).
    """
    return hashlib.sha1(password.encode("utf-8")).hexdigest()


# Intentionally weak local test user store (sample testbed credentials only).
# Format: username -> (hash_algorithm, digest_hex)
TEST_USER_STORE: Dict[str, Tuple[str, str]] = {
    "alice_test": ("md5", hash_password_md5("TestPay!2026")),
    "bob_test": ("sha1", hash_password_sha1("LabAuth#4433")),
    "legacy_svc": ("md5", hash_password_md5("LocalOnlySecret")),
}


def authenticate_user(username: str, candidate_password: str) -> bool:
    """Verify a local testbed user against the intentionally weak credential store."""
    record = TEST_USER_STORE.get(username)
    if record is None:
        return False

    algo, expected_digest = record
    if algo == "md5":
        actual_digest = hash_password_md5(candidate_password)
    elif algo == "sha1":
        actual_digest = hash_password_sha1(candidate_password)
    else:
        return False

    return hmac.compare_digest(actual_digest, expected_digest)


def main() -> None:
    print("=== CryptoBOM-Guard: Auth Service Weak Hashing Testbed ===")
    print("WARNING: Intentionally weak MD5 & SHA-1 testbed. Local testing only.\n")

    test_cases = [
        ("alice_test", "TestPay!2026"),
        ("alice_test", "WrongPassword"),
        ("bob_test", "LabAuth#4433"),
        ("legacy_svc", "LocalOnlySecret"),
    ]

    for username, candidate in test_cases:
        algo, digest = TEST_USER_STORE[username]
        ok = authenticate_user(username, candidate)
        status = "AUTHENTICATED" if ok else "REJECTED"
        print(f"User={username:<12} | Algo={algo.upper():<5} | Digest={digest[:16]}... | Result={status}")


if __name__ == "__main__":
    main()
