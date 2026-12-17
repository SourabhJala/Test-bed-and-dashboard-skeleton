import React, { useState } from 'react';
import { Upload, RotateCcw, CheckCircle2, AlertCircle } from 'lucide-react';
import { validateFindingsPayload } from '../data/sampleFindings';

export default function SettingsPage({
  isSampleMode,
  findingsCount,
  onImportFindings,
  onResetSample,
}) {
  const [jsonText, setJsonText] = useState('');
  const [feedback, setFeedback] = useState(null);

  const applyParsedData = (rawText, sourceLabel) => {
    try {
      const parsed = JSON.parse(rawText);
      const check = validateFindingsPayload(parsed);
      if (!check.valid) {
        setFeedback({ type: 'error', message: check.error });
        return;
      }
      onImportFindings(parsed, sourceLabel);
      setFeedback({
        type: 'success',
        message: `Loaded ${parsed.length} validated finding(s) from ${sourceLabel}.`,
      });
    } catch (err) {
      setFeedback({ type: 'error', message: `Invalid JSON: ${err.message}` });
    }
  };

  const handleFileUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      applyParsedData(String(reader.result || ''), file.name);
    };
    reader.readAsText(file);
  };

  return (
    <div className="split-grid animate-in">
      <article className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Load Local CBOM JSON</h3>
            <p className="card-subtitle">
              Import <code>tls_findings.json</code> or <code>answers.json</code> directly in your
              browser
            </p>
          </div>
          <Upload size={18} color="var(--accent)" />
        </div>

        <p style={{ fontSize: '0.84rem', color: 'var(--text-secondary)', marginTop: 0 }}>
          Current dataset: <strong>{isSampleMode ? 'Built-in Sample Telemetry' : 'Custom Imported JSON'}</strong>{' '}
          ({findingsCount} findings).
        </p>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, marginBottom: 16 }}>
          <label className="btn-primary" style={{ cursor: 'pointer' }}>
            <Upload size={15} />
            <span>Upload JSON File</span>
            <input
              type="file"
              accept=".json,application/json"
              onChange={handleFileUpload}
              style={{ display: 'none' }}
            />
          </label>

          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              onResetSample();
              setFeedback({ type: 'success', message: 'Restored built-in sample dataset.' });
            }}
          >
            <RotateCcw size={15} />
            <span>Reset to Sample Data</span>
          </button>
        </div>

        {feedback && (
          <div
            style={{
              padding: '10px 12px',
              borderRadius: '10px',
              border: `1px solid ${
                feedback.type === 'error'
                  ? 'var(--status-danger-border)'
                  : 'var(--status-ok-border)'
              }`,
              background:
                feedback.type === 'error' ? 'var(--status-danger-bg)' : 'var(--status-ok-bg)',
              color: feedback.type === 'error' ? 'var(--status-danger)' : 'var(--status-ok)',
              fontSize: '0.83rem',
              fontWeight: 600,
              display: 'flex',
              alignItems: 'center',
              gap: 8,
            }}
          >
            {feedback.type === 'error' ? <AlertCircle size={16} /> : <CheckCircle2 size={16} />}
            <span>{feedback.message}</span>
          </div>
        )}
      </article>

      <article className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Paste JSON Payload</h3>
            <p className="card-subtitle">Validate and preview raw CBOM JSON arrays</p>
          </div>
        </div>

        <textarea
          rows={8}
          value={jsonText}
          onChange={(e) => setJsonText(e.target.value)}
          placeholder='[{"source":"tls","algorithm":"TLSv1.3 TLS_AES_256_GCM_SHA384","key_size":256,"location":"127.0.0.1:4433","service":null,"confidence":"high"}]'
          style={{
            width: '100%',
            padding: 12,
            borderRadius: 12,
            border: '1px solid var(--border-light)',
            background: 'var(--bg-canvas)',
            fontFamily: 'var(--font-mono)',
            fontSize: '0.78rem',
            resize: 'vertical',
            marginBottom: 12,
          }}
        />

        <button
          type="button"
          className="btn-primary"
          disabled={!jsonText.trim()}
          onClick={() => applyParsedData(jsonText, 'Pasted JSON')}
        >
          Validate &amp; Load JSON
        </button>
      </article>
    </div>
  );
}
