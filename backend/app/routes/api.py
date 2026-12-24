"""REST API routes for CryptoBOM-Guard Member 4 integration platform."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from app import __version__
from app.adapters import AstScannerAdapter, BinaryScannerAdapter, TlsSnifferAdapter
from app.config import ANSWERS_FILE, MAX_IMPORT_BYTES, REPO_ROOT
from app.models.schemas import (
    AstScanRequest,
    BinaryScanRequest,
    ImportJsonRequest,
    TestbedRunRequest,
    TlsScanRequest,
)
from app.services.normalization import SchemaValidationError, normalize_payload
from app.services.reporting import (
    build_consolidated_report,
    export_cyclonedx_cbom,
    export_findings_csv,
    export_html_report,
)
from app.services.storage import get_state_store
from app.services.testbed import list_testbed_targets, run_testbed_target
from app.services.validation import validate_against_ground_truth

router = APIRouter(prefix="/api")


def _adapters() -> dict[str, Any]:
    return {
        "ast": AstScannerAdapter(),
        "binary": BinaryScannerAdapter(),
        "tls": TlsSnifferAdapter(),
    }


def _execute_and_persist_scan(adapter: Any, scan_kwargs: dict[str, Any]) -> dict[str, Any]:
    store = get_state_store()
    raw_result = adapter.scan(**scan_kwargs)
    scan_id = store.new_scan_id(raw_result.scanner_id)
    normalized_findings: list[dict[str, Any]] = []
    schema_name = raw_result.metadata.get("schema_variant")
    parse_error: str | None = None

    if raw_result.status == "completed" and raw_result.raw_payload is not None:
        try:
            normalized_findings, detected_schema = normalize_payload(
                raw_result.raw_payload,
                default_source=raw_result.scanner_id,
                origin="scan",
                scan_id=scan_id,
                timestamp=raw_result.finished_at,
            )
            schema_name = detected_schema
        except SchemaValidationError as exc:
            parse_error = f"Normalization error: {exc}"

    effective_status = "failed" if parse_error else raw_result.status
    effective_error = parse_error or raw_result.error

    scan_record = {
        "id": scan_id,
        "scanner_id": raw_result.scanner_id,
        "scanner_name": raw_result.scanner_name,
        "target": raw_result.target,
        "status": effective_status,
        "started_at": raw_result.started_at,
        "finished_at": raw_result.finished_at,
        "duration_ms": raw_result.duration_ms,
        "findings_count": len(normalized_findings),
        "command": raw_result.command,
        "stdout": raw_result.stdout,
        "stderr": raw_result.stderr,
        "error": effective_error,
        "metadata": {
            **raw_result.metadata,
            **({"schema_detected": schema_name} if schema_name else {}),
        },
    }
    store.add_scan_and_findings(scan_record, normalized_findings)
    return {
        "scan": scan_record,
        "findings": normalized_findings,
    }


@router.get("/health")
def health_check() -> dict[str, Any]:
    store = get_state_store()
    scanners = {k: a.get_status().available for k, a in _adapters().items()}
    return {
        "status": "ok",
        "service": "cryptobom-guard-member4-backend",
        "version": __version__,
        "repo_root": str(REPO_ROOT),
        "answers_json_present": ANSWERS_FILE.is_file(),
        "scanners_available": scanners,
        "stored_scans": len(store.list_scans()),
        "stored_findings": len(store.list_findings()),
        "updated_at": store.updated_at(),
    }


@router.get("/scanners")
def get_scanners() -> dict[str, Any]:
    statuses = [adapter.get_status().to_dict() for adapter in _adapters().values()]
    return {
        "scanners": statuses,
        "available_count": sum(1 for s in statuses if s["available"]),
        "total_count": len(statuses),
    }


@router.post("/scans/ast")
def run_ast_scan(req: AstScanRequest) -> JSONResponse:
    result = _execute_and_persist_scan(_adapters()["ast"], {"target_path": req.target_path})
    status_code = 200 if result["scan"]["status"] == "completed" else 503 if result["scan"]["status"] == "unavailable" else 422
    return JSONResponse(status_code=status_code, content=result)


@router.post("/scans/binary")
def run_binary_scan(req: BinaryScanRequest) -> JSONResponse:
    result = _execute_and_persist_scan(_adapters()["binary"], {"target_path": req.target_path})
    status_code = 200 if result["scan"]["status"] == "completed" else 503 if result["scan"]["status"] == "unavailable" else 422
    return JSONResponse(status_code=status_code, content=result)


@router.post("/scans/tls")
def run_tls_scan(req: TlsScanRequest) -> JSONResponse:
    result = _execute_and_persist_scan(
        _adapters()["tls"],
        {
            "mode": req.mode,
            "pcap_path": req.pcap_path,
            "interface": req.interface,
            "port": req.port,
            "duration_seconds": req.duration_seconds,
        },
    )
    status_code = 200 if result["scan"]["status"] == "completed" else 503 if result["scan"]["status"] == "unavailable" else 422
    return JSONResponse(status_code=status_code, content=result)


@router.get("/scans")
def list_scans(
    scanner: str | None = Query(default=None, pattern="^(ast|binary|tls)$"),
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, Any]:
    scans = get_state_store().list_scans()
    if scanner:
        scans = [s for s in scans if s.get("scanner_id") == scanner]
    return {"scans": scans[:limit], "total": len(scans)}


@router.get("/findings")
def list_findings(
    source: str | None = Query(default=None, pattern="^(ast|binary|tls)$"),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|safe)$"),
    confidence: str | None = Query(default=None, pattern="^(high|medium|low)$"),
    algorithm: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> dict[str, Any]:
    findings = get_state_store().list_findings()

    if source:
        findings = [f for f in findings if f.get("source") == source]
    if severity:
        findings = [f for f in findings if f.get("severity") == severity]
    if confidence:
        findings = [f for f in findings if f.get("confidence") == confidence]
    if algorithm:
        alg_low = algorithm.strip().lower()
        findings = [
            f
            for f in findings
            if alg_low in str(f.get("algorithm", "")).lower()
            or alg_low in str(f.get("canonical_algorithm", "")).lower()
        ]
    if search:
        q = search.strip().lower()
        findings = [
            f
            for f in findings
            if q
            in " ".join(
                str(f.get(k) or "")
                for k in ("id", "algorithm", "canonical_algorithm", "source", "location", "service", "severity", "description", "cipher_suite", "tls_version")
            ).lower()
        ]

    return {
        "findings": findings,
        "total": len(findings),
        "imports": get_state_store().list_imports()[:10],
    }


@router.delete("/findings")
def clear_findings() -> dict[str, Any]:
    removed = get_state_store().clear_findings()
    return {"cleared": removed}


@router.get("/findings/{finding_id}")
def get_finding_by_id(finding_id: str) -> dict[str, Any]:
    finding = get_state_store().get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
    return finding


@router.get("/validation")
def get_validation() -> dict[str, Any]:
    findings = get_state_store().list_findings()
    return validate_against_ground_truth(findings, answers_path=ANSWERS_FILE)


@router.get("/testbed")
def get_testbed() -> dict[str, Any]:
    return {"targets": list_testbed_targets()}


@router.post("/testbed/{target_id}/execute")
def execute_testbed(target_id: str, req: TestbedRunRequest) -> JSONResponse:
    result = run_testbed_target(target_id, action=req.action, timeout_seconds=req.timeout_seconds)
    status_code = 200 if result.get("status") in {"ok", "completed"} else 404 if "Unknown testbed" in str(result.get("error", "")) else 503 if result.get("status") == "unavailable" else 422
    return JSONResponse(status_code=status_code, content=result)


@router.get("/reports")
def get_reports(
    format: str = Query(default="json", pattern="^(json|csv|html|cbom)$"),
):
    store = get_state_store()
    findings = store.list_findings()
    scans = store.list_scans()
    validation = validate_against_ground_truth(findings, answers_path=ANSWERS_FILE)
    report = build_consolidated_report(findings, scans, validation)

    if format == "csv":
        return PlainTextResponse(
            content=export_findings_csv(findings),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="cryptobom-findings.csv"'},
        )
    if format == "html":
        return HTMLResponse(
            content=export_html_report(report),
            headers={"Content-Disposition": 'attachment; filename="cryptobom-report.html"'},
        )
    if format == "cbom":
        return JSONResponse(
            content=export_cyclonedx_cbom(findings),
            headers={"Content-Disposition": 'attachment; filename="cryptobom-cbom.json"'},
        )
    return report


@router.post("/import")
def import_json(req: ImportJsonRequest) -> dict[str, Any]:
    try:
        normalized, schema_name = normalize_payload(
            req.payload,
            default_source=req.default_source,
            origin="import",
        )
    except SchemaValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = get_state_store().add_import(
        source_name=req.source_name,
        schema_name=schema_name,
        findings=normalized,
        replace_existing=req.replace_existing,
    )
    return {
        "import": record,
        "schema_detected": schema_name,
        "findings_count": len(normalized),
        "findings": normalized,
    }


@router.post("/import/file")
async def import_json_file(
    file: UploadFile = File(...),
    default_source: str | None = Form(default=None),
    replace_existing: bool = Form(default=False),
) -> dict[str, Any]:
    raw_bytes = await file.read(MAX_IMPORT_BYTES + 1)
    if len(raw_bytes) > MAX_IMPORT_BYTES:
        raise HTTPException(status_code=413, detail=f"Uploaded file exceeds {MAX_IMPORT_BYTES} byte limit.")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid UTF-8 JSON file: {exc}") from exc

    if default_source and default_source not in {"ast", "binary", "tls"}:
        raise HTTPException(status_code=400, detail="default_source must be 'ast', 'binary', or 'tls'.")

    try:
        normalized, schema_name = normalize_payload(
            payload,
            default_source=default_source,
            origin="import",
        )
    except SchemaValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = get_state_store().add_import(
        source_name=file.filename or "upload.json",
        schema_name=schema_name,
        findings=normalized,
        replace_existing=replace_existing,
    )
    return {
        "import": record,
        "schema_detected": schema_name,
        "findings_count": len(normalized),
        "findings": normalized,
    }
