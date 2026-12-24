import React, { useState } from 'react';
import { Upload, RotateCcw, Trash2, CheckCircle2, AlertCircle, Server } from 'lucide-react';
import { api } from '../services/api';
import { normalizeClientPayload } from '../utils/crypto';

export default function SettingsPage({
  backendHealth,
  backendOnline,
  scanners,
  isDemoMode,
  findingsCount,
  onImported,
  onResetDemo,
  onClearRealFindings,
}) {
  const [jsonText, setJsonText] = useState('');
  const [replaceExisting, setReplaceExisting] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [busy, setBusy] = useState(false);

  const applyPayload = async (rawText, sourceName) => {
    setBusy(true);
    setFeedback(null);
    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      setFeedback({ type: 'error', message: `Invalid JSON syntax: ${err.message}` });
      setBusy(false);
      return;
    }

    try {
      if (backendOnline) {
        const res = await api.importJson(parsed, sourceName, replaceExisting);
        setFeedback({
          type: 'ok',
          message: `Imported ${res.findings_count} finding(s) via backend (detected schema: ${res.schema_detected}).`,
        });
        await onImported(null, sourceName, true);
      } else {
        const { findings, schema } = normalizeClientPayload(parsed, 'import');
        setFeedback({
          type: 'ok',
          message: `Normalized ${findings.length} finding(s) locally (detected schema: ${schema}).`,
        });
        await onImported(findings, sourceName, false, replaceExisting);
      }
    } catch (err) {
      setFeedback({ type: 'error', message: err.message });
    } finally {
      setBusy(false);
    }
  };

  const handleFileUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => applyPayload(String(reader.result || ''), file.name);
    reader.readAsText(file);
    e.target.value = '';
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2">
        <section className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Import Scanner JSON / CBOM</h3>
              <p className="card-subtitle">
                Supports Member 1 AST, Member 2 binary report, Member 3 <code>tls_findings.json</code>, <code>answers.json</code>, and CycloneDX 1.6 CBOM.
              </p>
            </div>
            <Upload size={18} color="var(--accent)" />
          </div>

          <p className="text-sm muted" style={{ marginTop: 0 }}>
            Active dataset: <strong>{isDemoMode ? 'DEMO DATA (Built-in Preview)' : 'Live / Imported Findings'}</strong> ({findingsCount} findings).
          </p>

          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: '0.8rem', marginBottom: 14, cursor: 'pointer' }}>
            <input type="checkbox" checked={replaceExisting} onChange={(e) => setReplaceExisting(e.target.checked)} />
            <span>Replace existing findings instead of merging</span>
          </label>

          <div className="toolbar" style={{ marginBottom: 12 }}>
            <label className="btn btn-primary" style={{ cursor: busy ? 'wait' : 'pointer' }}>
              <Upload size={14} />
              <span>{busy ? 'Importing...' : 'Upload JSON File'}</span>
              <input type="file" accept=".json,application/json" onChange={handleFileUpload} disabled={busy} style={{ display: 'none' }} />
            </label>

            <button type="button" className="btn" onClick={onResetDemo}>
              <RotateCcw size={14} />
              <span>Load DEMO DATA</span>
            </button>

            {backendOnline && (
              <button type="button" className="btn btn-danger" onClick={onClearRealFindings}>
                <Trash2 size={14} />
                <span>Clear Stored Findings</span>
              </button>
            )}
          </div>

          {feedback && (
            <div className={`banner ${feedback.type === 'error' ? 'error' : 'ok'}`}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {feedback.type === 'error' ? <AlertCircle size={15} /> : <CheckCircle2 size={15} />}
                <span>{feedback.message}</span>
              </div>
            </div>
          )}
        </section>

        <section className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Paste Raw JSON Payload</h3>
              <p className="card-subtitle">Auto-detect schema and normalize into Unified Findings</p>
            </div>
          </div>

          <textarea
            rows={7}
            className="textarea"
            value={jsonText}
            onChange={(e) => setJsonText(e.target.value)}
            placeholder='[{"source":"tls","algorithm":"TLSv1.3","key_size":null,"location":"127.0.0.1:4433","service":"localhost","confidence":"high"}]'
            style={{ marginBottom: 10 }}
          />
          <button type="button" className="btn btn-primary" disabled={busy || !jsonText.trim()} onClick={() => applyPayload(jsonText, 'pasted.json')}>
            Validate &amp; Import
          </button>
        </section>
      </div>

      <section className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Backend &amp; Integration Status</h3>
            <p className="card-subtitle">FastAPI integration service health and scanner binary discovery</p>
          </div>
          <Server size={18} color="var(--accent)" />
        </div>

        <div className="kv-grid" style={{ marginBottom: 14 }}>
          <span className="kv-label">Backend API</span>
          <span className="kv-value">
            <span className={`badge ${backendOnline ? 'badge-safe' : 'badge-medium'}`}>
              {backendOnline ? 'Connected' : 'Offline / Standalone'}
            </span>
          </span>
          <span className="kv-label">Endpoint</span>
          <span className="kv-value mono">{api.baseUrl}</span>
          <span className="kv-label">Version</span>
          <span className="kv-value mono">{backendHealth?.version || '2.0.0 (UI)'}</span>
          <span className="kv-label">answers.json</span>
          <span className="kv-value">{backendHealth ? (backendHealth.answers_json_present ? 'Present' : 'Missing') : 'Embedded fallback available'}</span>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th>Scanner</th><th>Language</th><th>Status</th><th>Executable</th><th>CLI Template</th></tr>
            </thead>
            <tbody>
              {scanners.map((sc) => (
                <tr key={sc.id}>
                  <td><strong>{sc.name}</strong></td>
                  <td className="text-sm">{sc.language}</td>
                  <td>
                    <span className={`badge ${sc.available ? 'badge-safe' : 'badge-medium'}`}>
                      {sc.available ? 'Available' : 'Unavailable'}
                    </span>
                  </td>
                  <td className="mono text-sm">{sc.executable || 'Not configured'}</td>
                  <td className="mono text-sm">{sc.command_template}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
