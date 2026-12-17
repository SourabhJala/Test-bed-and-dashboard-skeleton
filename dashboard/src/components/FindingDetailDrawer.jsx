import React from 'react';
import { X, AlertTriangle, CheckCircle2 } from 'lucide-react';
import { extractTlsInfo, isWeakFinding } from '../data/sampleFindings';

function getRemediationNote(finding) {
  const alg = (finding.algorithm || '').toUpperCase();
  if (alg.includes('DES') && !alg.includes('3DES')) {
    return 'Replace DES (56-bit) with AES-256-GCM or ChaCha20-Poly1305 authenticated encryption.';
  }
  if (alg.includes('3DES')) {
    return 'Disable 3DES cipher suites (Sweet32 vulnerability); prefer TLS_AES_256_GCM_SHA384 or ECDHE-AES-GCM.';
  }
  if (alg.includes('RSA') && finding.key_size && finding.key_size < 2048) {
    return 'Upgrade RSA modulus to at least 2048 bits (3072+ bits recommended) or migrate to ECDSA P-256 / Ed25519.';
  }
  if (alg.includes('MD5') || alg.includes('SHA-1') || alg.includes('SHA1')) {
    return 'Replace MD5/SHA-1 with Argon2id/bcrypt/scrypt for passwords, or SHA-256/SHA-3 for integrity checks.';
  }
  if (finding.source === 'tls') {
    return 'Ensure TLS 1.3 or strong TLS 1.2 AEAD suites (ECDHE + AES-GCM / ChaCha20-Poly1305) are enforced.';
  }
  return 'Algorithm meets modern symmetric baseline; verify key rotation, IV uniqueness, and authenticated mode.';
}

export default function FindingDetailDrawer({ finding, onClose }) {
  if (!finding) return null;

  const weak = isWeakFinding(finding);
  const { tlsVersion, cipherSuite } = extractTlsInfo(finding);

  return (
    <div className="drawer-overlay" onClick={onClose} role="dialog" aria-modal="true">
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <h3>Finding Inspector</h3>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close inspector">
            <X size={17} />
          </button>
        </div>

        <div
          style={{
            padding: '12px 14px',
            borderRadius: '12px',
            border: `1px solid ${weak ? 'var(--status-danger-border)' : 'var(--status-ok-border)'}`,
            background: weak ? 'var(--status-danger-bg)' : 'var(--status-ok-bg)',
            color: weak ? 'var(--status-danger)' : 'var(--status-ok)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            fontWeight: 700,
            fontSize: '0.86rem',
          }}
        >
          {weak ? <AlertTriangle size={18} /> : <CheckCircle2 size={18} />}
          <span>{weak ? 'Weak or Deprecated Cryptography Detected' : 'Modern Baseline Cipher'}</span>
        </div>

        <div className="kv-list">
          <span className="kv-label">Algorithm</span>
          <span className="kv-value mono-text">{finding.algorithm}</span>

          <span className="kv-label">Source</span>
          <span className="kv-value">{finding.source.toUpperCase()}</span>

          <span className="kv-label">Key Size</span>
          <span className="kv-value">
            {finding.key_size !== null ? `${finding.key_size} bits` : 'null (not applicable / unknown)'}
          </span>

          <span className="kv-label">Location</span>
          <span className="kv-value mono-text">{finding.location}</span>

          <span className="kv-label">Service</span>
          <span className="kv-value">{finding.service ?? 'null'}</span>

          <span className="kv-label">Confidence</span>
          <span className="kv-value" style={{ textTransform: 'capitalize' }}>
            {finding.confidence}
          </span>

          {tlsVersion && (
            <>
              <span className="kv-label">TLS Version</span>
              <span className="kv-value">{tlsVersion}</span>
            </>
          )}

          {cipherSuite && (
            <>
              <span className="kv-label">Cipher Suite</span>
              <span className="kv-value mono-text">{cipherSuite}</span>
            </>
          )}
        </div>

        <div>
          <h4 style={{ margin: '0 0 6px', fontSize: '0.88rem' }}>Security Guidance</h4>
          <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
            {getRemediationNote(finding)}
          </p>
        </div>

        <div>
          <h4 style={{ margin: '0 0 4px', fontSize: '0.88rem' }}>Raw Common JSON Payload</h4>
          <pre className="code-block">{JSON.stringify(finding, null, 2)}</pre>
        </div>
      </div>
    </div>
  );
}
