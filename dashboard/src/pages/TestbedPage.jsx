import React, { useState } from 'react';
import { Play, Wrench, ShieldCheck, Copy, Check, AlertTriangle } from 'lucide-react';
import { api } from '../services/api';
import { algorithmFamily, normalizeLocation } from '../utils/crypto';

export default function TestbedPage({ targets, findings, backendOnline, onRefresh }) {
  const [logsById, setLogsById] = useState({});
  const [busyId, setBusyId] = useState(null);
  const [copiedId, setCopiedId] = useState(null);

  const handleAction = async (targetId, action) => {
    setBusyId(`${targetId}:${action}`);
    try {
      const res = await api.executeTestbed(targetId, action, 20);
      setLogsById((prev) => ({ ...prev, [targetId]: res }));
      await onRefresh();
    } catch (err) {
      setLogsById((prev) => ({
        ...prev,
        [targetId]: {
          status: err.data?.status || 'error',
          stdout: err.data?.stdout || '',
          stderr: err.data?.stderr || '',
          error: err.data?.error || err.message,
        },
      }));
    } finally {
      setBusyId(null);
    }
  };

  const copyCommands = (id, cmds) => {
    navigator.clipboard?.writeText(cmds.join('\n'));
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const isExpectedMatched = (exp) =>
    findings.some((f) => {
      if (f.source !== exp.source) return false;
      if (algorithmFamily(f.algorithm) !== algorithmFamily(exp.algorithm)) return false;
      const el = normalizeLocation(exp.location);
      const al = normalizeLocation(f.location);
      return al === el || al.endsWith(`/${el}`);
    });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="banner warn">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <AlertTriangle size={16} />
          <span>
            <strong>LOCAL EDUCATIONAL TESTBED:</strong> These four targets are intentionally vulnerable for cryptographic benchmarking only. Never expose them externally or deploy them to production.
          </span>
        </div>
      </div>

      <div className="grid-2">
        {targets.map((t) => {
          const log = logsById[t.id];
          return (
            <section className="card" key={t.id} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="card-header" style={{ marginBottom: 0 }}>
                <div>
                  <h3 className="card-title">{t.name}</h3>
                  <p className="card-subtitle">{t.owner} · <code>{t.path}</code></p>
                </div>
                <span className={`badge ${t.ready ? 'badge-safe' : 'badge-medium'}`}>
                  {backendOnline ? (t.ready ? 'Ready' : 'Tools Missing') : 'Offline'}
                </span>
              </div>

              <p className="text-sm muted" style={{ margin: 0 }}>{t.summary}</p>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {(t.algorithms || []).map((a) => (
                  <span key={a} className="badge badge-high">{a}</span>
                ))}
              </div>

              {t.compatibility_note && (
                <div className="banner info text-sm">{t.compatibility_note}</div>
              )}

              <div className="toolbar">
                {(t.supported_actions || []).map((action) => (
                  <button
                    key={action}
                    type="button"
                    className={`btn btn-sm ${action === 'run' ? 'btn-primary' : ''}`}
                    disabled={!backendOnline || busyId === `${t.id}:${action}`}
                    onClick={() => handleAction(t.id, action)}
                  >
                    {action === 'run' && <Play size={13} />}
                    {action === 'compile' && <Wrench size={13} />}
                    {action === 'check' && <ShieldCheck size={13} />}
                    <span>
                      {busyId === `${t.id}:${action}`
                        ? 'Running...'
                        : action.charAt(0).toUpperCase() + action.slice(1)}
                    </span>
                  </button>
                ))}
                <button type="button" className="btn btn-sm" onClick={() => copyCommands(t.id, t.commands || [])}>
                  {copiedId === t.id ? <Check size={13} /> : <Copy size={13} />}
                  <span>{copiedId === t.id ? 'Copied' : 'Copy CLI'}</span>
                </button>
              </div>

              <pre className="code-block">{(t.commands || []).join('\n')}</pre>

              {(t.expected_findings || []).length > 0 && (
                <div>
                  <div className="text-sm" style={{ fontWeight: 600, marginBottom: 6 }}>
                    Expected Ground Truth vs. Loaded Findings
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {t.expected_findings.map((exp, i) => {
                      const matched = isExpectedMatched(exp);
                      return (
                        <div
                          key={i}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: 8,
                            padding: '6px 10px',
                            borderRadius: 6,
                            background: 'var(--bg-input)',
                            border: '1px solid var(--border)',
                            fontSize: '0.76rem',
                          }}
                        >
                          <span className="mono">
                            {exp.algorithm}{exp.key_size ? `-${exp.key_size}` : ''} @ {exp.location}
                          </span>
                          <span className={`badge ${matched ? 'badge-safe' : 'badge-medium'}`}>
                            {matched ? 'Matched' : 'Not Loaded'}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {log && (
                <div>
                  <div className="text-sm" style={{ fontWeight: 600, marginBottom: 4 }}>
                    Last Execution ({log.status}{log.duration_ms !== undefined ? ` · ${log.duration_ms} ms` : ''})
                  </div>
                  <pre className="code-block">
                    {[log.error, log.stdout, log.stderr].filter(Boolean).join('\n') || '(no output)'}
                  </pre>
                </div>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
