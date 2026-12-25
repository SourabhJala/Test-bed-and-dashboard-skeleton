import React from 'react';
import { X, ShieldAlert, CheckCircle2 } from 'lucide-react';
import { extractTlsMetadata } from '../utils/crypto';

export default function FindingDetailDrawer({ finding, onClose }) {
  if (!finding) return null;

  const isRisky = ['critical', 'high'].includes(finding.severity);
  const { tlsVersion, cipherSuite } = extractTlsMetadata(finding);

  return (
    <div className="drawer-overlay" onClick={onClose} role="dialog" aria-modal="true" aria-label="Finding Detail">
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <div>
            <span className="eyebrow accent">FINDING RECORD</span>
            <h3 style={{ marginTop: 2 }}>Inspection Details</h3>
            <span className="mono muted text-sm">{finding.id}</span>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose} aria-label="Close details">
            <X size={15} />
          </button>
        </div>

        <div className={`banner ${isRisky ? 'error' : finding.severity === 'safe' ? 'ok' : 'info'}`}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            {isRisky ? <ShieldAlert size={17} /> : <CheckCircle2 size={17} />}
            <strong>{(finding.severity || 'medium').toUpperCase()} — {finding.algorithm}</strong>
          </div>
          <span className={`badge badge-${finding.source}`}>{finding.source}</span>
        </div>

        <div className="kv-grid">
          <span className="kv-label">Scanner</span>
          <span className="kv-value">{finding.scanner || finding.source.toUpperCase()}</span>

          <span className="kv-label">Canonical Alg</span>
          <span className="kv-value mono">{finding.canonical_algorithm || finding.algorithm}</span>

          <span className="kv-label">Key Size</span>
          <span className="kv-value mono">
            {finding.key_size !== null && finding.key_size !== undefined ? `${finding.key_size} bits` : 'null (unknown / keyless)'}
          </span>

          <span className="kv-label">Location</span>
          <span className="kv-value mono">{finding.location}</span>

          <span className="kv-label">Service</span>
          <span className="kv-value">{finding.service || 'null'}</span>

          <span className="kv-label">Confidence</span>
          <span className="kv-value" style={{ textTransform: 'capitalize' }}>{finding.confidence}</span>

          <span className="kv-label">Origin</span>
          <span className="kv-value" style={{ textTransform: 'capitalize' }}>{finding.origin || 'scan'}</span>

          <span className="kv-label">Timestamp</span>
          <span className="kv-value mono text-sm">{finding.timestamp || '—'}</span>

          {tlsVersion && (
            <>
              <span className="kv-label">TLS Version</span>
              <span className="kv-value mono">{tlsVersion}</span>
            </>
          )}
          {cipherSuite && (
            <>
              <span className="kv-label">Cipher Suite</span>
              <span className="kv-value mono">{cipherSuite}</span>
            </>
          )}
        </div>

        <div>
          <h4 style={{ margin: '0 0 6px', fontSize: '0.84rem' }}>Risk Assessment</h4>
          <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
            {finding.description || 'No description available.'}
          </p>
        </div>

        <div>
          <h4 style={{ margin: '0 0 6px', fontSize: '0.84rem' }}>Recommended Remediation</h4>
          <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--accent)' }}>
            {finding.replacement || 'Review cryptographic configuration against policy.'}
          </p>
        </div>

        <div>
          <h4 style={{ margin: '0 0 6px', fontSize: '0.84rem' }}>Original Evidence &amp; Raw Metadata</h4>
          <pre className="code-block">{JSON.stringify(finding.evidence || finding, null, 2)}</pre>
        </div>
      </div>
    </div>
  );
}
