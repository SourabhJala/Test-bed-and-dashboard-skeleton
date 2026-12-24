"""Report aggregation and export generators (JSON, CSV, CycloneDX 1.6 CBOM, HTML)."""

from __future__ import annotations

import csv
import html
import io
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from app.utils.crypto_names import algorithm_family, split_location

SEVERITY_ORDER = ("critical", "high", "medium", "low", "safe")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_consolidated_report(
    findings: list[dict[str, Any]],
    scans: list[dict[str, Any]],
    validation: dict[str, Any],
) -> dict[str, Any]:
    severity_counts = Counter(f.get("severity", "medium") for f in findings)
    scanner_counts = Counter(f.get("source", "unknown") for f in findings)
    algorithm_counts = Counter(algorithm_family(f.get("algorithm", "")) for f in findings)

    weak_findings = [f for f in findings if f.get("severity") in {"critical", "high"}]

    scanner_summary: dict[str, dict[str, Any]] = {}
    for src in ("ast", "binary", "tls"):
        src_findings = [f for f in findings if f.get("source") == src]
        src_scans = [s for s in scans if s.get("scanner_id") == src]
        src_sev = Counter(f.get("severity", "medium") for f in src_findings)
        scanner_summary[src] = {
            "findings": len(src_findings),
            "scans": len(src_scans),
            "critical": src_sev.get("critical", 0),
            "high": src_sev.get("high", 0),
            "medium": src_sev.get("medium", 0),
            "low": src_sev.get("low", 0),
            "safe": src_sev.get("safe", 0),
            "last_scan_status": src_scans[0].get("status") if src_scans else "never_run",
        }

    algorithm_inventory = []
    for family, count in algorithm_counts.most_common():
        family_items = [f for f in findings if algorithm_family(f.get("algorithm", "")) == family]
        severities = [f.get("severity", "medium") for f in family_items]
        worst = next((s for s in SEVERITY_ORDER if s in severities), "medium")
        key_sizes = sorted({f["key_size"] for f in family_items if isinstance(f.get("key_size"), int)})
        algorithm_inventory.append({
            "algorithm": family,
            "count": count,
            "worst_severity": worst,
            "key_sizes": key_sizes,
            "sources": sorted({f.get("source", "unknown") for f in family_items}),
        })

    return {
        "generated_at": _utc_now(),
        "total_findings": len(findings),
        "total_scans": len(scans),
        "severity_counts": {sev: severity_counts.get(sev, 0) for sev in SEVERITY_ORDER},
        "scanner_counts": {src: scanner_counts.get(src, 0) for src in ("ast", "binary", "tls")},
        "scanner_summary": scanner_summary,
        "algorithm_inventory": algorithm_inventory,
        "weak_findings_count": len(weak_findings),
        "weak_findings": weak_findings,
        "validation_summary": validation.get("summary", {}),
        "findings": findings,
    }


def export_findings_csv(findings: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    fieldnames = [
        "id",
        "source",
        "algorithm",
        "canonical_algorithm",
        "key_size",
        "location",
        "service",
        "severity",
        "confidence",
        "tls_version",
        "cipher_suite",
        "scanner",
        "description",
        "replacement",
        "timestamp",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for item in findings:
        writer.writerow(item)
    return buf.getvalue()


def _primitive_for_algorithm(alg: str) -> str:
    upper = alg.upper()
    if any(h in upper for h in ("MD5", "SHA")):
        return "hash"
    if any(c in upper for c in ("DES", "AES", "RC4", "CHACHA20", "NULL")):
        return "block-cipher"
    if any(a in upper for a in ("RSA", "ECDSA", "ED25519", "ML-DSA")):
        return "signature"
    if any(k in upper for k in ("ECDH", "DH", "ML-KEM")):
        return "key-agree"
    return "unknown"


def export_cyclonedx_cbom(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate a CycloneDX 1.6 JSON CBOM compatible with Member 3's `cbom-export`."""
    components: list[dict[str, Any]] = []
    for idx, f in enumerate(findings, start=1):
        alg = f.get("canonical_algorithm") or f.get("algorithm") or "UNKNOWN"
        is_protocol = alg.startswith(("TLSv", "SSLv"))
        loc, line = split_location(f.get("location", ""))
        occurrence: dict[str, Any] = {"location": loc}
        if line is not None:
            occurrence["line"] = line

        if is_protocol:
            crypto_props: dict[str, Any] = {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": alg,
                },
            }
        else:
            alg_props: dict[str, Any] = {"primitive": _primitive_for_algorithm(alg)}
            if isinstance(f.get("key_size"), int):
                alg_props["parameterSetIdentifier"] = str(f["key_size"])
            crypto_props = {
                "assetType": "algorithm",
                "algorithmProperties": alg_props,
            }

        props = [
            {"name": "cryptobom:source", "value": str(f.get("source", ""))},
            {"name": "cryptobom:confidence", "value": str(f.get("confidence", ""))},
            {"name": "cryptobom:risk", "value": str(f.get("severity", ""))},
        ]
        if f.get("service"):
            props.append({"name": "cryptobom:service", "value": str(f["service"])})
        if f.get("description"):
            props.append({"name": "cryptobom:reason", "value": str(f["description"])})
        if f.get("replacement"):
            props.append({"name": "cryptobom:replacement", "value": str(f["replacement"])})

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f.get("id") or f"F-{idx:03d}",
            "name": f.get("algorithm", alg),
            "cryptoProperties": crypto_props,
            "evidence": {"occurrences": [occurrence]},
            "properties": props,
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _utc_now(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CryptoBOM-Guard",
                        "version": "2.0.0",
                    }
                ]
            },
        },
        "components": components,
    }


def export_html_report(report: dict[str, Any]) -> str:
    """Render a self-contained downloadable HTML security report."""
    sev = report["severity_counts"]
    val = report["validation_summary"]
    rows = []
    for f in report.get("findings", []):
        severity = str(f.get("severity", "medium"))
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(f.get('id', '')))}</code></td>"
            f"<td>{html.escape(str(f.get('source', '')).upper())}</td>"
            f"<td><strong>{html.escape(str(f.get('algorithm', '')))}</strong></td>"
            f"<td>{html.escape(str(f.get('key_size') if f.get('key_size') is not None else '—'))}</td>"
            f"<td><span class='badge badge-{html.escape(severity)}'>{html.escape(severity.upper())}</span></td>"
            f"<td>{html.escape(str(f.get('confidence', '')).title())}</td>"
            f"<td><code>{html.escape(str(f.get('location', '')))}</code></td>"
            f"<td>{html.escape(str(f.get('service') or '—'))}</td>"
            f"<td>{html.escape(str(f.get('replacement') or '—'))}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='9' class='empty'>No findings recorded.</td></tr>"

    recall_txt = f"{val.get('detection_rate')}%" if val.get("detection_rate") is not None else "N/A"
    f1_txt = f"{val.get('f1_score'):.2f}" if isinstance(val.get("f1_score"), (int, float)) else "N/A"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CryptoBOM-Guard Security Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; color: #f8fafc; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 14px 16px; }}
  .card .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: #94a3b8; }}
  .card .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #1e293b; border-radius: 10px; overflow: hidden; font-size: 13px; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #1e293b; vertical-align: top; }}
  th {{ background: #0f172a; color: #94a3b8; font-size: 11px; text-transform: uppercase; letter-spacing: .05em; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #7dd3fc; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .badge-critical {{ background: #450a0a; color: #fca5a5; border: 1px solid #7f1d1d; }}
  .badge-high {{ background: #431407; color: #fdba74; border: 1px solid #7c2d12; }}
  .badge-medium {{ background: #422006; color: #fde047; border: 1px solid #713f12; }}
  .badge-low {{ background: #082f49; color: #7dd3fc; border: 1px solid #0c4a6e; }}
  .badge-safe {{ background: #052e16; color: #86efac; border: 1px solid #14532d; }}
  .empty {{ text-align: center; color: #64748b; padding: 24px; }}
</style>
</head>
<body>
  <div class="wrap">
    <h1>CryptoBOM-Guard — Consolidated Cryptographic Report</h1>
    <div class="meta">Generated: {html.escape(report['generated_at'])} · Member 4 Integration &amp; Intelligence Dashboard</div>
    <div class="grid">
      <div class="card"><div class="label">Total Findings</div><div class="val">{report['total_findings']}</div></div>
      <div class="card"><div class="label">Critical</div><div class="val" style="color:#f87171">{sev['critical']}</div></div>
      <div class="card"><div class="label">High</div><div class="val" style="color:#fb923c">{sev['high']}</div></div>
      <div class="card"><div class="label">Medium</div><div class="val" style="color:#facc15">{sev['medium']}</div></div>
      <div class="card"><div class="label">Low</div><div class="val" style="color:#38bdf8">{sev['low']}</div></div>
      <div class="card"><div class="label">Detection Rate</div><div class="val" style="color:#22d3ee">{recall_txt}</div></div>
      <div class="card"><div class="label">F1 Score</div><div class="val">{f1_txt}</div></div>
    </div>
    <table>
      <thead>
        <tr>
          <th>ID</th><th>Source</th><th>Algorithm</th><th>Key Size</th>
          <th>Severity</th><th>Confidence</th><th>Location</th><th>Service</th><th>Recommended Action</th>
        </tr>
      </thead>
      <tbody>{table_body}</tbody>
    </table>
  </div>
</body>
</html>
"""
