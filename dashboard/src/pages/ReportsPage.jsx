import React, { useMemo } from 'react';
import { Download, FileJson, FileSpreadsheet, FileCode2, ShieldCheck } from 'lucide-react';
import { api } from '../services/api';
import {
  SEVERITY_ORDER,
  algorithmFamily,
  computeLocalValidation,
  findingsToCsv,
  triggerDownload,
} from '../utils/crypto';

export default function ReportsPage({
  findings,
  validationData,
  backendOnline,
  isDemoMode,
}) {
  const validation = useMemo(
    () => validationData || computeLocalValidation(findings),
    [validationData, findings]
  );

  const inventory = useMemo(() => {
    const map = new Map();
    for (const f of findings) {
      const fam = algorithmFamily(f.algorithm);
      if (!map.has(fam)) {
        map.set(fam, { algorithm: fam, count: 0, severities: new Set(), keySizes: new Set(), sources: new Set() });
      }
      const entry = map.get(fam);
      entry.count += 1;
      entry.severities.add(f.severity || 'medium');
      if (typeof f.key_size === 'number') entry.keySizes.add(f.key_size);
      entry.sources.add(f.source);
    }
    return Array.from(map.values())
      .map((e) => ({
        ...e,
        worst: SEVERITY_ORDER.find((s) => e.severities.has(s)) || 'medium',
        keySizes: Array.from(e.keySizes).sort((a, b) => a - b),
        sources: Array.from(e.sources).sort(),
      }))
      .sort((a, b) => b.count - a.count);
  }, [findings]);

  const weakFindings = useMemo(
    () => findings.filter((f) => ['critical', 'high'].includes(f.severity)),
    [findings]
  );

  const s = validation.summary || {};

  const handleExport = (format) => {
    if (backendOnline && !isDemoMode) {
      window.open(api.downloadUrl(format), '_blank', 'noopener,noreferrer');
      return;
    }
    if (format === 'json') {
      triggerDownload('cryptobom-report.json', JSON.stringify({ generated_at: new Date().toISOString(), demo_mode: isDemoMode, total_findings: findings.length, validation: s, inventory, findings }, null, 2), 'application/json');
    } else if (format === 'csv') {
      triggerDownload('cryptobom-findings.csv', findingsToCsv(findings), 'text/csv;charset=utf-8');
    } else if (format === 'cbom') {
      const cbom = {
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        version: 1,
        metadata: { timestamp: new Date().toISOString(), tools: { components: [{ type: 'application', name: 'CryptoBOM-Guard', version: '2.0.0' }] } },
        components: findings.map((f, i) => ({
          type: 'cryptographic-asset',
          'bom-ref': f.id || `F-${String(i + 1).padStart(3, '0')}`,
          name: f.algorithm,
          cryptoProperties: { assetType: 'algorithm', algorithmProperties: { ...(f.key_size ? { parameterSetIdentifier: String(f.key_size) } : {}) } },
          evidence: { occurrences: [{ location: f.location }] },
          properties: [
            { name: 'cryptobom:source', value: f.source },
            { name: 'cryptobom:risk', value: f.severity || 'medium' },
            { name: 'cryptobom:confidence', value: f.confidence },
          ],
        })),
      };
      triggerDownload('cryptobom-cbom.json', JSON.stringify(cbom, null, 2), 'application/json');
    } else if (format === 'validation') {
      triggerDownload('cryptobom-validation.json', JSON.stringify(validation, null, 2), 'application/json');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <section className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Consolidated Exports</h3>
            <p className="card-subtitle">
              {isDemoMode ? 'Exporting currently displayed DEMO DATA' : 'Exporting normalized live/imported findings'}
            </p>
          </div>
          <div className="toolbar">
            <button type="button" className="btn btn-sm btn-primary" onClick={() => handleExport('json')}>
              <FileJson size={14} /> <span>JSON Report</span>
            </button>
            <button type="button" className="btn btn-sm" onClick={() => handleExport('csv')}>
              <FileSpreadsheet size={14} /> <span>CSV Findings</span>
            </button>
            <button type="button" className="btn btn-sm" onClick={() => handleExport('cbom')}>
              <ShieldCheck size={14} /> <span>CycloneDX 1.6 CBOM</span>
            </button>
            {backendOnline && !isDemoMode && (
              <button type="button" className="btn btn-sm" onClick={() => handleExport('html')}>
                <FileCode2 size={14} /> <span>HTML Report</span>
              </button>
            )}
            <button type="button" className="btn btn-sm" onClick={() => triggerDownload('cryptobom-validation.json', JSON.stringify(validation, null, 2), 'application/json')}>
              <Download size={14} /> <span>Validation JSON</span>
            </button>
          </div>
        </div>
      </section>

      {/* Ground-Truth Validation Benchmark */}
      <section className="card">
        <div className="card-header">
          <div>
            <span className="eyebrow accent">01 / BENCHMARK ENGINE</span>
            <h3 className="card-title" style={{ marginTop: 4 }}>Ground-Truth Benchmark (<code>answers.json</code>)</h3>
            <p className="card-subtitle">
              Strict matching by source, canonical algorithm family, normalized location, and key size.
            </p>
          </div>
        </div>

        <div className="kpi-grid" style={{ marginBottom: 16 }}>
          <div className="kpi-card">
            <div className="kpi-label">Expected</div>
            <div className="kpi-value">{s.expected ?? 0}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Detected</div>
            <div className="kpi-value" style={{ color: 'var(--sev-safe)' }}>{s.detected ?? 0}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Missed</div>
            <div className="kpi-value" style={{ color: s.missed ? 'var(--sev-critical)' : 'var(--text-primary)' }}>{s.missed ?? 0}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Unexpected</div>
            <div className="kpi-value">{s.unexpected ?? 0}</div>
            <div className="kpi-note">{s.duplicates ?? 0} duplicate(s)</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Precision</div>
            <div className="kpi-value">{s.precision !== null && s.precision !== undefined ? `${(s.precision * 100).toFixed(1)}%` : 'N/A'}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Recall / F1</div>
            <div className="kpi-value" style={{ fontSize: '1.3rem', color: 'var(--accent)' }}>
              {s.recall !== null && s.recall !== undefined ? `${(s.recall * 100).toFixed(1)}%` : 'N/A'}
              {' / '}
              {s.f1_score !== null && s.f1_score !== undefined ? s.f1_score.toFixed(2) : 'N/A'}
            </div>
          </div>
        </div>

        <div className="table-wrap" style={{ marginBottom: 14 }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Scanner</th>
                <th>Expected</th>
                <th>Detected</th>
                <th>Missed</th>
                <th>Unexpected</th>
                <th>Duplicates</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1</th>
              </tr>
            </thead>
            <tbody>
              {['ast', 'binary', 'tls'].map((src) => {
                const b = validation.scanner_breakdown?.[src] || {};
                const m = b.metrics || {};
                return (
                  <tr key={src}>
                    <td><span className={`badge badge-${src}`}>{src}</span></td>
                    <td>{b.expected ?? 0}</td>
                    <td>{b.detected ?? 0}</td>
                    <td>{b.missed ?? 0}</td>
                    <td>{b.unexpected ?? 0}</td>
                    <td>{b.duplicates ?? 0}</td>
                    <td className="mono">{m.precision !== null && m.precision !== undefined ? `${(m.precision * 100).toFixed(1)}%` : 'N/A'}</td>
                    <td className="mono">{m.recall !== null && m.recall !== undefined ? `${(m.recall * 100).toFixed(1)}%` : 'N/A'}</td>
                    <td className="mono">{m.f1_score !== null && m.f1_score !== undefined ? m.f1_score.toFixed(2) : 'N/A'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {(validation.missed_findings || []).length > 0 && (
          <div style={{ marginTop: 10 }}>
            <div className="text-sm" style={{ fontWeight: 600, marginBottom: 6, color: 'var(--sev-high)' }}>
              Missed Expected Findings ({validation.missed_findings.length})
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr><th>Source</th><th>Algorithm</th><th>Key Size</th><th>Expected Location</th><th>Service</th></tr>
                </thead>
                <tbody>
                  {validation.missed_findings.map((m, idx) => (
                    <tr key={idx}>
                      <td><span className={`badge badge-${m.source}`}>{m.source}</span></td>
                      <td className="mono">{m.algorithm}</td>
                      <td className="mono">{m.key_size ?? '—'}</td>
                      <td className="mono text-sm">{m.location}</td>
                      <td>{m.service || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      <div className="grid-2">
        <section className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Algorithm Inventory</h3>
              <p className="card-subtitle">Consolidated by canonical algorithm family</p>
            </div>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Algorithm</th><th>Count</th><th>Worst Risk</th><th>Key Sizes</th><th>Sources</th></tr>
              </thead>
              <tbody>
                {inventory.length === 0 ? (
                  <tr><td colSpan={5} className="empty-state">No algorithms found.</td></tr>
                ) : (
                  inventory.map((row) => (
                    <tr key={row.algorithm}>
                      <td className="mono"><strong>{row.algorithm}</strong></td>
                      <td>{row.count}</td>
                      <td><span className={`badge badge-${row.worst}`}>{row.worst}</span></td>
                      <td className="mono text-sm">{row.keySizes.length ? row.keySizes.join(', ') : '—'}</td>
                      <td className="text-sm">{row.sources.join(', ').toUpperCase()}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Weak Cryptography Summary</h3>
              <p className="card-subtitle">Critical &amp; High severity items ({weakFindings.length})</p>
            </div>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Algorithm</th><th>Severity</th><th>Location</th><th>Replacement</th></tr>
              </thead>
              <tbody>
                {weakFindings.length === 0 ? (
                  <tr><td colSpan={4} className="empty-state">No critical or high severity findings.</td></tr>
                ) : (
                  weakFindings.map((w) => (
                    <tr key={w.id}>
                      <td className="mono"><strong>{w.algorithm}</strong></td>
                      <td><span className={`badge badge-${w.severity}`}>{w.severity}</span></td>
                      <td className="mono text-sm">{w.location}</td>
                      <td className="text-sm muted">{w.replacement || '—'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
