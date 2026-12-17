import React from 'react';
import { ShieldAlert, ShieldCheck, KeyRound, Lock } from 'lucide-react';
import {
  extractTlsInfo,
  isWeakFinding,
  normalizeAlgorithmFamily,
} from '../data/sampleFindings';

export default function AlgorithmAnalysisPage({ findings, onInspectFinding }) {
  const weakItems = findings.filter(isWeakFinding);
  const strongItems = findings.filter((f) => !isWeakFinding(f));
  const tlsItems = findings.filter((f) => f.source === 'tls');

  const familyGroups = findings.reduce((acc, item) => {
    const fam = normalizeAlgorithmFamily(item);
    if (!acc[fam]) {
      acc[fam] = { family: fam, total: 0, weak: 0, sources: new Set() };
    }
    acc[fam].total += 1;
    if (isWeakFinding(item)) acc[fam].weak += 1;
    acc[fam].sources.add(item.source);
    return acc;
  }, {});

  const families = Object.values(familyGroups);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      <div className="split-grid animate-in">
        <article className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Weak &amp; Deprecated Primitives ({weakItems.length})</h3>
              <p className="card-subtitle">Algorithms below NIST / modern cryptographic baselines</p>
            </div>
            <ShieldAlert size={19} color="var(--status-danger)" />
          </div>
          <div className="activity-list">
            {weakItems.map((item, idx) => (
              <div className="activity-item" key={`${item.location}-${idx}`}>
                <div>
                  <p className="activity-title mono-text">{item.algorithm}</p>
                  <p className="activity-detail">
                    {item.location} · {item.key_size ? `${item.key_size}-bit` : 'keyless / digest'}
                  </p>
                </div>
                <button
                  type="button"
                  className="inspect-btn"
                  onClick={() => onInspectFinding(item)}
                >
                  Inspect
                </button>
              </div>
            ))}
          </div>
        </article>

        <article className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Compliant / Modern Primitives ({strongItems.length})</h3>
              <p className="card-subtitle">Algorithms meeting 128-bit+ symmetric AEAD / modern specs</p>
            </div>
            <ShieldCheck size={19} color="var(--status-ok)" />
          </div>
          <div className="activity-list">
            {strongItems.map((item, idx) => (
              <div className="activity-item" key={`${item.location}-${idx}`}>
                <div>
                  <p className="activity-title mono-text">{item.algorithm}</p>
                  <p className="activity-detail">
                    {item.location} · {item.key_size ? `${item.key_size}-bit` : 'N/A'}
                  </p>
                </div>
                <button
                  type="button"
                  className="inspect-btn"
                  onClick={() => onInspectFinding(item)}
                >
                  Inspect
                </button>
              </div>
            ))}
          </div>
        </article>
      </div>

      <div className="split-grid animate-in">
        <article className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Algorithm Family Matrix</h3>
              <p className="card-subtitle">Cross-source visibility by cryptographic family</p>
            </div>
            <KeyRound size={18} color="var(--accent)" />
          </div>
          <div className="table-scroll">
            <table className="findings-table">
              <thead>
                <tr>
                  <th>Family</th>
                  <th>Count</th>
                  <th>Weak</th>
                  <th>Observed Sources</th>
                </tr>
              </thead>
              <tbody>
                {families.map((fam) => (
                  <tr key={fam.family}>
                    <td className="mono-text" style={{ fontWeight: 700 }}>{fam.family}</td>
                    <td>{fam.total}</td>
                    <td>{fam.weak}</td>
                    <td>{Array.from(fam.sources).join(', ').toUpperCase()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>

        <article className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">TLS Version &amp; Cipher Posture</h3>
              <p className="card-subtitle">Parsed from Member 3 Go TLS Sniffer schema</p>
            </div>
            <Lock size={18} color="var(--accent)" />
          </div>
          <div className="activity-list">
            {tlsItems.length === 0 ? (
              <p style={{ color: 'var(--text-muted)', fontSize: '0.86rem' }}>
                No TLS findings in the active dataset.
              </p>
            ) : (
              tlsItems.map((item, idx) => {
                const { tlsVersion, cipherSuite } = extractTlsInfo(item);
                return (
                  <div className="activity-item" key={`tls-${idx}`}>
                    <div>
                      <p className="activity-title">{tlsVersion || 'TLS Observation'}</p>
                      <p className="activity-detail">{cipherSuite || item.algorithm}</p>
                    </div>
                    <span className={`badge badge-conf-${item.confidence}`}>
                      {item.confidence}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </article>
      </div>
    </div>
  );
}
