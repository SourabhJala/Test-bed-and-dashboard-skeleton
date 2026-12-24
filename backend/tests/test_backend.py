"""Unit and integration tests for CryptoBOM-Guard Member 4 backend.

Runs with stdlib `unittest` (no extra packages required) and is also pytest-compatible.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.adapters import AstScannerAdapter, BinaryScannerAdapter, TlsSnifferAdapter  # noqa: E402
from app.config import ANSWERS_FILE, REPO_ROOT  # noqa: E402
from app.services.normalization import SchemaValidationError, normalize_payload  # noqa: E402
from app.services.reporting import (  # noqa: E402
    build_consolidated_report,
    export_cyclonedx_cbom,
    export_findings_csv,
    export_html_report,
)
from app.services.risk_engine import score_finding  # noqa: E402
from app.services.storage import StateStore  # noqa: E402
from app.services.testbed import list_testbed_targets, run_testbed_target  # noqa: E402
from app.services.validation import validate_against_ground_truth  # noqa: E402
from app.utils.security import UnsafePathError, redact_sensitive_text, resolve_safe_path  # noqa: E402


class TestNormalizationAndRiskEngine(unittest.TestCase):
    def test_risk_scoring_policy_alignment(self) -> None:
        self.assertEqual(score_finding("DES", 56, "testbed/payment/CryptoDemo.java:56").severity, "critical")
        self.assertEqual(score_finding("RSA", 1024, "testbed/payment/CryptoDemo.java:80").severity, "critical")
        self.assertEqual(score_finding("RSA", 2048, "cert.pem").severity, "medium")
        self.assertEqual(score_finding("MD5", None, "testbed/auth/app.py:26").rule_name, "password-hash-weak")
        self.assertEqual(score_finding("MD5", None, "utils/checksum.py:10").rule_name, "high-weak-hash")
        self.assertEqual(score_finding("SHA-1", None, "testbed/auth/app.py:38").severity, "high")
        self.assertEqual(score_finding("AES", 128, "testbed/binary/crypto_demo.c:81").severity, "low")
        self.assertEqual(score_finding("AES", 256, "api.py:10").severity, "safe")
        self.assertEqual(score_finding("TLSv1.3", None, "127.0.0.1:4433").severity, "safe")
        self.assertEqual(score_finding("TLSv1.0", None, "127.0.0.1:4434").severity, "high")
        self.assertEqual(score_finding("ML-KEM", None, "127.0.0.1:4433").severity, "safe")
        self.assertEqual(score_finding("TLSv1.3 TLS_AES_256_GCM_SHA384", 256, "127.0.0.1:4433").severity, "safe")
        self.assertEqual(score_finding("OFFERED TLS_RSA_WITH_3DES_EDE_CBC_SHA", 168, "127.0.0.1:4433").severity, "high")

    def test_normalize_member1_extended_ast_schema(self) -> None:
        raw = [
            {
                "file": "testbed/payment/CryptoDemo.java",
                "service": "payment",
                "language": "java",
                "line": 56,
                "category": "cipher",
                "algorithm": "DES",
                "mode": "ECB",
                "padding": "PKCS5Padding",
                "key_size": 56,
                "indicator": "Cipher.getInstance",
            }
        ]
        normalized, schema = normalize_payload(raw, origin="scan")
        self.assertEqual(schema, "member1-ast-extended")
        self.assertEqual(len(normalized), 1)
        f = normalized[0]
        self.assertEqual(f["source"], "ast")
        self.assertEqual(f["location"], "testbed/payment/CryptoDemo.java:56")
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["evidence"]["indicator"], "Cipher.getInstance")

    def test_normalize_member2_binary_report(self) -> None:
        raw = {
            "file": "testbed/binary/crypto_demo",
            "is_elf": True,
            "findings": [
                {
                    "category": "symbol",
                    "algorithm": "MD5",
                    "indicator": "MD5_Init",
                    "confidence": "high",
                    "offset": None,
                },
                {
                    "category": "byte_pattern",
                    "algorithm": "AES",
                    "indicator": "63 7C 77 7B F2 6B 6F C5",
                    "confidence": "medium",
                    "offset": 4096,
                },
            ],
        }
        normalized, schema = normalize_payload(raw, origin="import")
        self.assertEqual(schema, "member2-binary-report")
        self.assertEqual(len(normalized), 2)
        self.assertEqual(normalized[0]["source"], "binary")
        self.assertEqual(normalized[1]["location"], "testbed/binary/crypto_demo@0x1000")
        self.assertEqual(normalized[1]["evidence"]["offset"], 4096)

    def test_normalize_cyclonedx_cbom_roundtrip(self) -> None:
        answers = json.loads(ANSWERS_FILE.read_text(encoding="utf-8"))
        base_norm, _ = normalize_payload(answers)
        cbom = export_cyclonedx_cbom(base_norm)
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        reimported, schema = normalize_payload(cbom, origin="import")
        self.assertEqual(schema, "cyclonedx-1.6-cbom")
        self.assertEqual(len(reimported), len(answers))

    def test_rejects_invalid_payload(self) -> None:
        with self.assertRaises(SchemaValidationError):
            normalize_payload({"not": "valid"})
        with self.assertRaises(SchemaValidationError):
            normalize_payload([{"source": "bad", "algorithm": "AES", "location": "x", "confidence": "high"}])


class TestGroundTruthValidation(unittest.TestCase):
    def test_perfect_match_against_answers_json(self) -> None:
        answers = json.loads(ANSWERS_FILE.read_text(encoding="utf-8"))
        actual, _ = normalize_payload(answers)
        result = validate_against_ground_truth(actual, answers_path=ANSWERS_FILE)
        s = result["summary"]
        self.assertEqual(s["expected"], 6)
        self.assertEqual(s["detected"], 6)
        self.assertEqual(s["missed"], 0)
        self.assertEqual(s["unexpected"], 0)
        self.assertEqual(s["precision"], 1.0)
        self.assertEqual(s["recall"], 1.0)
        self.assertEqual(s["f1_score"], 1.0)

    def test_algorithm_name_alone_does_not_count_as_detected(self) -> None:
        wrong_location = [
            {
                "source": "ast",
                "algorithm": "DES",
                "key_size": 56,
                "location": "other/unrelated.java:999",
                "service": "other",
                "confidence": "high",
            }
        ]
        norm, _ = normalize_payload(wrong_location)
        result = validate_against_ground_truth(norm, answers_path=ANSWERS_FILE)
        self.assertEqual(result["summary"]["detected"], 0)
        self.assertEqual(result["summary"]["missed"], 6)
        self.assertEqual(result["summary"]["in_scope_unexpected"], 1)

    def test_duplicate_detection_is_explicit(self) -> None:
        answers = json.loads(ANSWERS_FILE.read_text(encoding="utf-8"))
        duplicated, _ = normalize_payload([answers[0], answers[0]])
        result = validate_against_ground_truth(duplicated, answers_path=ANSWERS_FILE)
        self.assertEqual(result["summary"]["detected"], 1)
        self.assertEqual(result["summary"]["duplicates"], 1)
        self.assertEqual(result["summary"]["precision"], 1.0)


class TestSecurityAdaptersAndReporting(unittest.TestCase):
    def test_path_traversal_blocked(self) -> None:
        with self.assertRaises(UnsafePathError):
            resolve_safe_path("../../etc/passwd")
        with self.assertRaises(UnsafePathError):
            resolve_safe_path("testbed/\x00evil")
        ok = resolve_safe_path("testbed/auth/app.py")
        self.assertTrue(str(ok).startswith(str(REPO_ROOT.resolve())))

    def test_secret_redaction(self) -> None:
        sample = "password='SuperSecretPassword!' -----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        redacted = redact_sensitive_text(sample)
        self.assertNotIn("SuperSecretPassword", redacted)
        self.assertNotIn("abc", redacted)
        self.assertIn("[REDACTED PRIVATE KEY]", redacted)

    def test_unavailable_adapters_are_honest(self) -> None:
        ast_res = AstScannerAdapter(executable_override="/nonexistent/ast-scanner").scan("testbed/auth")
        self.assertEqual(ast_res.status, "unavailable")
        self.assertIsNone(ast_res.raw_payload)

        bin_res = BinaryScannerAdapter(executable_override="/nonexistent/binary-scanner").scan("testbed/binary/crypto_demo.c")
        self.assertEqual(bin_res.status, "unavailable")
        self.assertIsNone(bin_res.raw_payload)

        tls_res = TlsSnifferAdapter(executable_override="/nonexistent/tls-sniffer").scan(mode="live", interface="lo", port=4433)
        self.assertEqual(tls_res.status, "unavailable")
        self.assertIsNone(tls_res.raw_payload)

    def test_testbed_auth_executes_safely(self) -> None:
        targets = list_testbed_targets()
        self.assertEqual({t["id"] for t in targets}, {"payment", "auth", "binary", "tls"})
        res = run_testbed_target("auth", action="run", timeout_seconds=10)
        self.assertEqual(res["status"], "completed")
        self.assertIn("AUTHENTICATED", res["stdout"])
        self.assertIn("REJECTED", res["stdout"])

    def test_storage_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.json")
            answers = json.loads(ANSWERS_FILE.read_text(encoding="utf-8"))
            norm, schema = normalize_payload(answers, origin="import")
            store.add_import(source_name="answers.json", schema_name=schema, findings=norm)
            self.assertEqual(len(store.list_findings()), 6)

            val = validate_against_ground_truth(store.list_findings(), answers_path=ANSWERS_FILE)
            report = build_consolidated_report(store.list_findings(), store.list_scans(), val)
            self.assertEqual(report["total_findings"], 6)

            csv_text = export_findings_csv(store.list_findings())
            self.assertIn("algorithm", csv_text)
            self.assertIn("DES", csv_text)

            html_text = export_html_report(report)
            self.assertIn("CryptoBOM-Guard", html_text)
            self.assertIn("100.0%", html_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
