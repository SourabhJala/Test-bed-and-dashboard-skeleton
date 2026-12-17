import React, { useState } from 'react';
import { Check, Copy, FlaskConical } from 'lucide-react';
import { TESTBED_MODULES } from '../data/sampleFindings';

export default function TestbedPage() {
  const [copiedId, setCopiedId] = useState(null);

  const handleCopy = (id, commands) => {
    navigator.clipboard?.writeText(commands.join('\n'));
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      <article className="card animate-in">
        <div className="card-header">
          <div>
            <h3 className="card-title">Member 4 Vulnerable Testbed Suite</h3>
            <p className="card-subtitle">
              Intentionally weak local test targets for Member 1 (AST), Member 2 (ELF Binary), and
              Member 3 (Go TLS Sniffer)
            </p>
          </div>
          <FlaskConical size={20} color="var(--accent)" />
        </div>
        <p style={{ margin: 0, fontSize: '0.88rem', color: 'var(--text-secondary)' }}>
          Every planted algorithm in the Java, Python, and C testbeds is cataloged in{' '}
          <code className="mono-text">answers.json</code> at the project root for automated
          scanner accuracy benchmarking.
        </p>
      </article>

      <div className="split-grid animate-in">
        {TESTBED_MODULES.map((mod) => (
          <article className="card" key={mod.id}>
            <div className="card-header" style={{ marginBottom: 10 }}>
              <div>
                <h3 className="card-title">{mod.name}</h3>
                <p className="card-subtitle">{mod.owner}</p>
              </div>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => handleCopy(mod.id, mod.commands)}
              >
                {copiedId === mod.id ? <Check size={14} /> : <Copy size={14} />}
                <span>{copiedId === mod.id ? 'Copied' : 'Copy'}</span>
              </button>
            </div>

            <p style={{ fontSize: '0.84rem', color: 'var(--text-secondary)', margin: '0 0 10px' }}>
              {mod.summary}
            </p>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 8 }}>
              {mod.algorithms.map((alg) => (
                <span className="weak-tag" key={alg}>
                  {alg}
                </span>
              ))}
            </div>

            <div className="mono-text" style={{ fontSize: '0.75rem', marginBottom: 6 }}>
              Path: {mod.path}
            </div>
            <pre className="code-block">{mod.commands.join('\n')}</pre>
          </article>
        ))}
      </div>
    </div>
  );
}
