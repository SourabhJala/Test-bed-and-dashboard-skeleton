"""Normalization engine for all CryptoBOM-Guard scanner and CBOM JSON formats.

Supported input schemas (auto-detected without modifying external scanners):
1. Frozen 6-field team schema (Member 3 `tls-sniffer`, `TLS-Sniffer` branch `ast-scanner`, `answers.json`)
2. Member 1 `main` branch `ast-scanner` extended schema (`file`, `service`, `language`, `line`, `category`, `algorithm`, `mode`, `padding`, `key_size`, `indicator`)
3. Member 2 `main` branch `binary-scanner` report (`file`, `is_elf`, `findings: [{ category, algorithm, indicator, confidence, offset }]`)
4. CycloneDX 1.6 CBOM JSON (`bomFormat: "CycloneDX"`, `components: [...]`)
5. Already-normalized unified finding arrays (re-import)
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from app.services.risk_engine import score_finding
from app.utils.crypto_names import canonicalize_algorithm, extract_tls_metadata, normalize_location_key

VALID_SOURCES = {"ast", "binary", "tls"}
VALID_CONFIDENCE = {"high", "medium", "low"}
VALID_SEVERITY = {"critical", "high", "medium", "low", "safe"}

SCANNER_LABELS = {
    "ast": "Member 1 AST Scanner",
    "binary": "Member 2 Binary Scanner",
    "tls": "Member 3 TLS Sniffer",
}


class SchemaValidationError(ValueError):
    """Raised when an imported JSON payload does not match any supported schema."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _deterministic_id(source: str, algorithm: str, key_size: int | None, location: str, service: str | None, extra: str = "") -> str:
    raw = f"{source}|{algorithm}|{key_size}|{normalize_location_key(location)}|{service or ''}|{extra}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10].upper()
    return f"CB-{source.upper()}-{digest}"


def _clean_confidence(value: Any, default: str = "high") -> str:
    if isinstance(value, str):
        low = value.strip().lower()
        if low in VALID_CONFIDENCE:
            return low
    return default


def _clean_key_size(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float) and value.is_integer() and value > 0:
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
        return parsed if parsed > 0 else None
    return None


def _build_unified(
    *,
    source: str,
    algorithm: str,
    key_size: int | None,
    location: str,
    service: str | None,
    confidence: str,
    raw_item: dict[str, Any],
    origin: str = "scan",
    scan_id: str | None = None,
    timestamp: str | None = None,
    scanner_label: str | None = None,
    explicit_severity: str | None = None,
    explicit_description: str | None = None,
    explicit_replacement: str | None = None,
    explicit_tls_version: str | None = None,
    explicit_cipher_suite: str | None = None,
    extra_id_salt: str = "",
) -> dict[str, Any]:
    ts = timestamp or _utc_now()
    canonical, eff_key_size = canonicalize_algorithm(algorithm, key_size)
    tls_ver, cipher_suite = extract_tls_metadata(
        algorithm,
        existing_version=explicit_tls_version or raw_item.get("tls_version"),
        existing_cipher=explicit_cipher_suite or raw_item.get("cipher_suite"),
    )
    risk = score_finding(algorithm, eff_key_size, location)

    severity = (
        explicit_severity.lower()
        if isinstance(explicit_severity, str) and explicit_severity.lower() in VALID_SEVERITY
        else risk.severity
    )
    description = explicit_description or risk.reason
    replacement = explicit_replacement or risk.replacement

    fid = raw_item.get("id")
    if not isinstance(fid, str) or not fid.strip():
        fid = _deterministic_id(source, algorithm, eff_key_size, location, service, extra_id_salt)

    evidence: dict[str, Any] = {"raw": raw_item}
    if "indicator" in raw_item:
        evidence["indicator"] = raw_item["indicator"]
    if "offset" in raw_item:
        evidence["offset"] = raw_item["offset"]
    if "mode" in raw_item:
        evidence["mode"] = raw_item["mode"]
    if "padding" in raw_item:
        evidence["padding"] = raw_item["padding"]
    if "language" in raw_item:
        evidence["language"] = raw_item["language"]
    if "category" in raw_item:
        evidence["category"] = raw_item["category"]

    return {
        "id": fid.strip(),
        "source": source,
        "algorithm": algorithm.strip(),
        "key_size": eff_key_size,
        "location": normalize_location_key(location),
        "service": service.strip() if isinstance(service, str) and service.strip() else None,
        "severity": severity,
        "confidence": _clean_confidence(confidence),
        "description": description,
        "evidence": evidence,
        "scanner": scanner_label or SCANNER_LABELS.get(source, f"{source.upper()} Scanner"),
        "timestamp": ts,
        "tls_version": tls_ver,
        "cipher_suite": cipher_suite,
        "replacement": replacement,
        "policy_rule": risk.rule_name,
        "canonical_algorithm": canonical,
        "origin": origin,
        "scan_id": scan_id,
    }


def _normalize_member1_extended(item: dict[str, Any], *, origin: str, scan_id: str | None, timestamp: str) -> dict[str, Any]:
    file_path = str(item.get("file") or "unknown")
    line = item.get("line")
    location = f"{file_path}:{line}" if isinstance(line, int) and line > 0 else file_path
    alg = str(item.get("algorithm") or "").strip()
    if not alg:
        raise SchemaValidationError("Member 1 AST finding is missing 'algorithm'.")
    mode = item.get("mode")
    padding = item.get("padding")
    indicator = item.get("indicator")
    desc_extra = f"AST indicator: {indicator}" if indicator else None
    if mode and padding:
        desc_extra = f"{desc_extra or 'AST finding'} ({alg}/{mode}/{padding})"
    return _build_unified(
        source="ast",
        algorithm=alg,
        key_size=_clean_key_size(item.get("key_size")),
        location=location,
        service=item.get("service"),
        confidence="high",  # AST tree-sitter structural match; Member 1 main omits confidence.
        raw_item=item,
        origin=origin,
        scan_id=scan_id,
        timestamp=timestamp,
        scanner_label="Member 1 AST Scanner",
        explicit_description=f"{score_finding(alg, _clean_key_size(item.get('key_size')), location).reason} [{desc_extra}]" if desc_extra else None,
    )


def _normalize_member2_report(payload: dict[str, Any], *, origin: str, scan_id: str | None, timestamp: str) -> list[dict[str, Any]]:
    file_path = str(payload.get("file") or "unknown-binary")
    is_elf = payload.get("is_elf")
    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise SchemaValidationError("Member 2 binary report 'findings' must be a list.")

    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            raise SchemaValidationError(f"Binary finding at index {idx} must be an object.")
        alg = str(item.get("algorithm") or "").strip()
        if not alg:
            raise SchemaValidationError(f"Binary finding at index {idx} is missing 'algorithm'.")
        offset = item.get("offset")
        location = f"{file_path}@0x{offset:x}" if isinstance(offset, int) else file_path
        service = "binary-demo" if "binary" in file_path.lower() or "crypto_demo" in file_path.lower() else None
        raw_with_ctx = {**item, "file": file_path, "is_elf": is_elf}
        cat = item.get("category", "indicator")
        ind = item.get("indicator", "")
        reason = score_finding(alg, None, file_path).reason
        desc = f"{reason} [Binary {cat}: {ind}]" if ind else reason
        normalized.append(
            _build_unified(
                source="binary",
                algorithm=alg,
                key_size=_clean_key_size(item.get("key_size")),
                location=location,
                service=service,
                confidence=_clean_confidence(item.get("confidence"), "medium"),
                raw_item=raw_with_ctx,
                origin=origin,
                scan_id=scan_id,
                timestamp=timestamp,
                scanner_label="Member 2 Binary Scanner",
                explicit_description=desc,
                extra_id_salt=str(offset if offset is not None else ind),
            )
        )
    return normalized


def _normalize_cyclonedx_cbom(payload: dict[str, Any], *, origin: str, scan_id: str | None, timestamp: str) -> list[dict[str, Any]]:
    components = payload.get("components")
    if not isinstance(components, list):
        raise SchemaValidationError("CycloneDX CBOM JSON is missing a valid 'components' array.")

    normalized: list[dict[str, Any]] = []
    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            continue
        if comp.get("type") not in {None, "cryptographic-asset"}:
            continue
        props = {
            p.get("name"): p.get("value")
            for p in (comp.get("properties") or [])
            if isinstance(p, dict) and p.get("name")
        }
        crypto_props = comp.get("cryptoProperties") or {}
        alg_props = crypto_props.get("algorithmProperties") or {}
        proto_props = crypto_props.get("protocolProperties") or {}

        source = str(props.get("cryptobom:source") or props.get("source") or "ast").lower()
        if source not in VALID_SOURCES:
            source = "tls" if proto_props.get("type") == "tls" else "ast"

        name = str(comp.get("name") or "").strip()
        if proto_props.get("version") and not name:
            name = str(proto_props["version"])
        if not name:
            raise SchemaValidationError(f"CBOM component at index {idx} has no name.")

        key_size = _clean_key_size(alg_props.get("parameterSetIdentifier"))
        if key_size is None:
            key_size = _clean_key_size(props.get("cryptobom:key_size"))

        location = "unknown"
        ev = comp.get("evidence") or {}
        occurrences = ev.get("occurrences") or []
        if occurrences and isinstance(occurrences[0], dict):
            occ = occurrences[0]
            loc = str(occ.get("location") or "unknown")
            line = occ.get("line")
            location = f"{loc}:{line}" if isinstance(line, int) else loc

        service = props.get("cryptobom:service") or props.get("service")
        confidence = _clean_confidence(props.get("cryptobom:confidence") or "high")
        raw_copy = {**comp}
        if isinstance(comp.get("bom-ref"), str):
            raw_copy.setdefault("id", comp["bom-ref"])

        normalized.append(
            _build_unified(
                source=source,
                algorithm=name,
                key_size=key_size,
                location=location,
                service=service if isinstance(service, str) else None,
                confidence=confidence,
                raw_item=raw_copy,
                origin=origin,
                scan_id=scan_id,
                timestamp=timestamp,
                explicit_severity=props.get("cryptobom:risk"),
                explicit_description=props.get("cryptobom:reason"),
                explicit_replacement=props.get("cryptobom:replacement"),
                explicit_tls_version=proto_props.get("version") if proto_props.get("type") == "tls" else None,
            )
        )
    return normalized


def normalize_payload(
    payload: Any,
    *,
    default_source: str | None = None,
    origin: str = "scan",
    scan_id: str | None = None,
    timestamp: str | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Detect schema and normalize any supported scanner output into unified findings.

    Returns `(normalized_findings, detected_schema_name)`.
    """
    ts = timestamp or _utc_now()

    # Case 1: CycloneDX 1.6 CBOM JSON
    if isinstance(payload, dict) and str(payload.get("bomFormat", "")).lower() == "cyclonedx":
        return _normalize_cyclonedx_cbom(payload, origin=origin, scan_id=scan_id, timestamp=ts), "cyclonedx-1.6-cbom"

    # Case 2: Member 2 binary-scanner report object
    if isinstance(payload, dict) and "findings" in payload and isinstance(payload.get("findings"), list) and ("is_elf" in payload or "file" in payload):
        return _normalize_member2_report(payload, origin=origin, scan_id=scan_id, timestamp=ts), "member2-binary-report"

    # Case 3: Wrapper object with `findings` array (e.g., exported report JSON)
    if isinstance(payload, dict) and "findings" in payload and isinstance(payload.get("findings"), list):
        findings, inner_schema = normalize_payload(
            payload["findings"],
            default_source=default_source,
            origin=origin,
            scan_id=scan_id,
            timestamp=ts,
        )
        return findings, f"wrapped-{inner_schema}"

    # Case 4: Array of findings
    if not isinstance(payload, list):
        raise SchemaValidationError(
            "Unsupported JSON schema. Expected a findings array, Member 2 binary report object, or CycloneDX 1.6 CBOM."
        )

    if len(payload) == 0:
        return [], "empty-array"

    normalized: list[dict[str, Any]] = []
    detected = "frozen-6-field"

    for idx, item in enumerate(payload):
        if not isinstance(item, dict):
            raise SchemaValidationError(f"Item at index {idx} must be an object.")

        # Member 1 main branch extended AST format (`file`, `line`, `indicator`, no `source`)
        if "file" in item and "indicator" in item and "source" not in item:
            detected = "member1-ast-extended"
            normalized.append(_normalize_member1_extended(item, origin=origin, scan_id=scan_id, timestamp=ts))
            continue

        # Frozen 6-field / unified finding format
        source = item.get("source") or default_source
        if not isinstance(source, str) or source.strip().lower() not in VALID_SOURCES:
            raise SchemaValidationError(
                f"Item {idx}: 'source' must be 'ast', 'binary', or 'tls' (received {source!r})."
            )
        source = source.strip().lower()

        algorithm = item.get("algorithm")
        if not isinstance(algorithm, str) or not algorithm.strip():
            raise SchemaValidationError(f"Item {idx}: 'algorithm' must be a non-empty string.")

        location = item.get("location")
        if not isinstance(location, str):
            raise SchemaValidationError(f"Item {idx}: 'location' must be a string.")

        service = item.get("service")
        if service is not None and not isinstance(service, str):
            raise SchemaValidationError(f"Item {idx}: 'service' must be a string or null.")

        key_size = item.get("key_size")
        if key_size is not None and not isinstance(key_size, (int, float)):
            raise SchemaValidationError(f"Item {idx}: 'key_size' must be a number or null.")

        confidence = item.get("confidence", "high")
        if not isinstance(confidence, str) or confidence.strip().lower() not in VALID_CONFIDENCE:
            raise SchemaValidationError(
                f"Item {idx}: 'confidence' must be 'high', 'medium', or 'low' (received {confidence!r})."
            )

        if "severity" in item and "evidence" in item:
            detected = "unified-finding"

        normalized.append(
            _build_unified(
                source=source,
                algorithm=algorithm,
                key_size=_clean_key_size(key_size),
                location=location,
                service=service,
                confidence=confidence,
                raw_item=item,
                origin=origin,
                scan_id=scan_id,
                timestamp=item.get("timestamp") if isinstance(item.get("timestamp"), str) else ts,
                scanner_label=item.get("scanner") if isinstance(item.get("scanner"), str) else None,
                explicit_severity=item.get("severity") or item.get("risk"),
                explicit_description=item.get("description") or item.get("reason"),
                explicit_replacement=item.get("replacement"),
            )
        )

    return normalized, detected
