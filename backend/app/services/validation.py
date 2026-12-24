"""Ground-truth validation engine against `answers.json`.

Strictly avoids false matches (never counts a finding as detected solely because
an algorithm name appears somewhere in scanner output). Matching requires:
- Same `source` (`ast`, `binary`, `tls`)
- Same canonical `algorithm_family` (e.g., `DES`, `RSA`, `MD5`, `SHA-1`, `AES`)
- Matching location:
  - exact normalized `file:line` match (confidence: exact)
  - OR same file/binary basename + compatible key_size when scanner emits byte offsets or omits line numbers (flagged as `partial_location`)
- Compatible `key_size` whenever expected specifies a numeric `key_size` and actual supplies one.

Handles duplicate actual findings explicitly so Precision / Recall / F1 are mathematically honest.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.config import ANSWERS_FILE
from app.services.normalization import normalize_payload
from app.utils.crypto_names import algorithm_family, normalize_location_key, split_location


def load_answers(path: Path = ANSWERS_FILE) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    normalized, _ = normalize_payload(raw, origin="import", timestamp="ground-truth")
    return normalized


def _match_score(expected: dict[str, Any], actual: dict[str, Any]) -> tuple[int, str]:
    """Return `(score, match_type)` where score == 0 means no match."""
    if expected.get("source") != actual.get("source"):
        return 0, "none"

    exp_fam = algorithm_family(expected.get("algorithm", ""))
    act_fam = algorithm_family(actual.get("algorithm", ""))
    if exp_fam != act_fam:
        return 0, "none"

    # Key-size compatibility: if both specify key_size, they must match.
    exp_ks = expected.get("key_size")
    act_ks = actual.get("key_size")
    if exp_ks is not None and act_ks is not None and int(exp_ks) != int(act_ks):
        return 0, "none"

    exp_loc = normalize_location_key(expected.get("location", ""))
    act_loc = normalize_location_key(actual.get("location", ""))
    # Allow absolute path prefix on actual location (e.g., /workspace/repo/testbed/auth/app.py:26)
    if act_loc == exp_loc or act_loc.endswith("/" + exp_loc):
        score = 100 if (exp_ks == act_ks) else 85
        return score, "exact"

    exp_file, exp_line = split_location(exp_loc)
    act_file, act_line = split_location(act_loc.split("@", 1)[0])

    # Match same source file stem for binary ELF findings (source crypto_demo.c vs compiled binary crypto_demo)
    exp_base = Path(exp_file).name.lower()
    act_base = Path(act_file).name.lower()
    exp_stem = Path(exp_file).stem.lower()
    act_stem = Path(act_file).stem.lower()

    if exp_loc != act_loc and exp_base == act_base:
        if exp_line is not None and act_line is not None:
            # Allow small line delta (<= 5 lines) for AST matching on wrapping statements.
            if abs(exp_line - act_line) <= 5:
                return 70, "near_line"
            return 0, "none"
        return 60, "same_file_no_line"

    if expected.get("source") == "binary" and exp_stem == act_stem:
        if exp_ks is None or act_ks is None or int(exp_ks) == int(act_ks):
            return 55, "binary_target_match"

    return 0, "none"


def _prf(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round((2 * precision * recall) / (precision + recall), 4)
    else:
        f1 = None
    return {
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "detection_rate": round((tp / (tp + fn)) * 100, 1) if (tp + fn) > 0 else None,
    }


def validate_against_ground_truth(
    actual_findings: list[dict[str, Any]],
    *,
    answers_path: Path = ANSWERS_FILE,
) -> dict[str, Any]:
    """Compare actual normalized findings against `answers.json`."""
    expected_findings = load_answers(answers_path)

    # Deduplicate exact-key duplicates in actual findings while reporting them explicitly.
    seen_keys: dict[tuple[Any, ...], dict[str, Any]] = {}
    unique_actual: list[dict[str, Any]] = []
    duplicate_findings: list[dict[str, Any]] = []

    for f in actual_findings:
        key = (
            f.get("source"),
            algorithm_family(f.get("algorithm", "")),
            f.get("key_size"),
            normalize_location_key(f.get("location", "")),
        )
        if key in seen_keys:
            duplicate_findings.append(f)
        else:
            seen_keys[key] = f
            unique_actual.append(f)

    # Greedy highest-score bipartite matching.
    candidate_pairs: list[tuple[int, str, int, int]] = []
    for ei, exp in enumerate(expected_findings):
        for ai, act in enumerate(unique_actual):
            score, mtype = _match_score(exp, act)
            if score > 0:
                candidate_pairs.append((score, mtype, ei, ai))

    candidate_pairs.sort(key=lambda item: item[0], reverse=True)

    matched_exp: set[int] = set()
    matched_act: set[int] = set()
    detected: list[dict[str, Any]] = []
    uncertain_matches: list[dict[str, Any]] = []

    for score, mtype, ei, ai in candidate_pairs:
        if ei in matched_exp or ai in matched_act:
            continue
        matched_exp.add(ei)
        matched_act.add(ai)
        entry = {
            "expected": expected_findings[ei],
            "actual": unique_actual[ai],
            "match_type": mtype,
            "match_score": score,
        }
        detected.append(entry)
        if mtype != "exact":
            uncertain_matches.append(entry)

    missed = [expected_findings[i] for i in range(len(expected_findings)) if i not in matched_exp]
    unexpected = [unique_actual[i] for i in range(len(unique_actual)) if i not in matched_act]

    # Overall metrics (only count unexpected findings whose source is present in answers.json
    # for fair FP calculation; TLS findings are still listed explicitly under unexpected/extra_sources).
    expected_sources = {e["source"] for e in expected_findings}
    in_scope_unexpected = [u for u in unexpected if u.get("source") in expected_sources]
    out_of_scope_findings = [u for u in unexpected if u.get("source") not in expected_sources]

    overall_metrics = _prf(len(detected), len(in_scope_unexpected), len(missed))

    scanner_breakdown: dict[str, dict[str, Any]] = {}
    for src in ("ast", "binary", "tls"):
        src_exp = [e for e in expected_findings if e["source"] == src]
        src_det = [d for d in detected if d["expected"]["source"] == src]
        src_mis = [m for m in missed if m["source"] == src]
        src_unx = [u for u in unexpected if u["source"] == src]
        src_dup = [d for d in duplicate_findings if d.get("source") == src]
        scanner_breakdown[src] = {
            "expected": len(src_exp),
            "detected": len(src_det),
            "missed": len(src_mis),
            "unexpected": len(src_unx),
            "duplicates": len(src_dup),
            "metrics": _prf(len(src_det), len(src_unx), len(src_mis)) if src_exp else {
                "precision": None,
                "recall": None,
                "f1_score": None,
                "detection_rate": None,
            },
        }

    return {
        "answers_file": str(answers_path.name),
        "has_actual_findings": len(actual_findings) > 0,
        "summary": {
            "expected": len(expected_findings),
            "actual_total": len(actual_findings),
            "actual_unique": len(unique_actual),
            "detected": len(detected),
            "missed": len(missed),
            "unexpected": len(unexpected),
            "in_scope_unexpected": len(in_scope_unexpected),
            "out_of_scope_findings": len(out_of_scope_findings),
            "duplicates": len(duplicate_findings),
            "uncertain_matches": len(uncertain_matches),
            **overall_metrics,
        },
        "scanner_breakdown": scanner_breakdown,
        "expected_findings": expected_findings,
        "detected_findings": detected,
        "missed_findings": missed,
        "unexpected_findings": unexpected,
        "duplicate_findings": duplicate_findings,
        "uncertain_matches": uncertain_matches,
        "notes": [
            "Precision, Recall, and F1 are computed over expected answers.json sources (ast, binary) only; TLS findings are tracked separately until TLS expectations are added to answers.json.",
            "Exact matches require matching source, canonical algorithm family, normalized location, and compatible key size.",
            "Member 2 compatibility note: current binary-scanner checks MD5_Init/EVP_sha1/DES_ecb_encrypt/RSA_generate_key_ex, whereas testbed/binary/crypto_demo.c uses OpenSSL EVP_md5/EVP_aes_128_cbc.",
        ],
    }
