import React, { useMemo, useState } from 'react';
import { Play, AlertCircle, CheckCircle2, ExternalLink } from 'lucide-react';
import { api } from '../services/api';
import { extractTlsMetadata } from '../utils/crypto';
import UnifiedFindingsTable from '../components/UnifiedFindingsTable';

export default function TlsPage({
  scannerMeta,
  findings,
  backendOnline,
  onInspect,
  onScanCompleted,
}) {
  const [mode, setMode] = useState('pcap');
  const [pcapPath, setPcapPath] = useState('testbed/tls/capture.pcap');
  const [iface, setIface] = useState('lo');
  const [port, setPort] = useState(4433);
  const [duration, setDuration] = useState(5);
  const [running, setRunning] = useState(false);
  const [resultMsg, setResultMsg] = useState(null);

  const summary = useMemo(() => {
    const versions = new Set();
    const suites = new Set();
    const kex = new Set();
    const weakCount = findings.filter((f) => ['critical', 'high'].includes(f.severity)).length;

    for (const f of findings) {
      const { tlsVersion, cipherSuite } = extractTlsMetadata(f);
      if (tlsVersion) versions.add(tlsVersion);
      if (cipherSuite) suites.add(cipherSuite);
      const alg = String(f.canonical_algorithm || f.algorithm || '');
      if (['ECDH', 'DH', 'ML-KEM'].includes(alg)) kex.add(alg);
      if (/^TLSv1\.[0-3]$/.test(alg)) versions.add(alg);
    }

    return {
      versions: Array.from(versions).sort(),
      suites: Array.from(suites).sort(),
      kex: Array.from(kex).sort(),
      weakCount,
    };
  }, [findings]);

  const handleRun = async () => {
    setRunning(true);
    setResultMsg(null);
    try {
      const data = await api.runTlsScan({
        mode,
        pcap_path: mode === 'pcap' ? pcapPath : null,
        interface: iface,
        port: Number(port),
        duration_seconds: Number(duration),
      });
      setResultMsg({
        type: 'ok',
        text: `TLS scan ${data.scan.id} completed (${data.findings.length} finding(s), ${data.scan.duration_ms} ms).`,
      });
      await onScanCompleted();
    } catch (err) {
      const scanErr = err.data?.scan?.error || err.message;
      const status = err.data?.scan?.status;
      setResultMsg({
        type: status === 'unavailable' ? 'warn' : 'error',
        text: scanErr,
      });
      if (err.data?.scan) await onScanCompleted();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">TLS Findings</div>
          <div className="kpi-value" style={{ color: 'var(--accent)' }}>{findings.length}</div>
          <div className="kpi-note">Protocol, cipher, KEX &amp; cert</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Observed Versions</div>
          <div className="kpi-value" style={{ fontSize: '1.15rem' }}>
            {summary.versions.length ? summary.versions.join(', ') : 'None'}
          </div>
          <div className="kpi-note">TLS 1.3 recommended</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Key Exchange</div>
          <div className="kpi-value" style={{ fontSize: '1.15rem' }}>
            {summary.kex.length ? summary.kex.join(', ') : '—'}
          </div>
          <div className="kpi-note">Classical vs. ML-KEM</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Weak TLS Configs</div>
          <div className="kpi-value" style={{ color: summary.weakCount ? 'var(--sev-critical)' : 'var(--sev-safe)' }}>
            {summary.weakCount}
          </div>
          <div className="kpi-note">Critical/High severity</div>
        </div>
      </div>

      <section className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">{scannerMeta.name}</h3>
            <p className="card-subtitle">
              {scannerMeta.language} ·{' '}
              <a href={scannerMeta.repository} target="_blank" rel="noreferrer">
                View TLS-Sniffer Branch <ExternalLink size={11} style={{ verticalAlign: 'middle' }} />
              </a>
            </p>
          </div>
          {scannerMeta.available ? (
            <span className="badge badge-safe"><CheckCircle2 size={11} /> Executable Ready</span>
          ) : (
            <span className="badge badge-medium"><AlertCircle size={11} /> Unavailable</span>
          )}
        </div>

        <div className="toolbar" style={{ marginBottom: 12 }}>
          <select className="select" value={mode} onChange={(e) => setMode(e.target.value)} aria-label="Capture mode">
            <option value="pcap">Offline PCAP Replay (-r)</option>
            <option value="live">Live Capture (-i)</option>
          </select>

          {mode === 'pcap' ? (
            <input
              type="text"
              className="input mono"
              style={{ minWidth: 260, flex: '1 1 260px' }}
              value={pcapPath}
              onChange={(e) => setPcapPath(e.target.value)}
              placeholder="testbed/tls/capture.pcap"
            />
          ) : (
            <>
              <input
                type="text"
                className="input mono"
                style={{ width: 110 }}
                value={iface}
                onChange={(e) => setIface(e.target.value)}
                placeholder="lo"
                aria-label="Interface"
              />
              <input
                type="number"
                className="input mono"
                style={{ width: 90 }}
                min={1}
                max={30}
                value={duration}
                onChange={(e) => setDuration(e.target.value)}
                aria-label="Duration seconds"
              />
            </>
          )}

          <input
            type="number"
            className="input mono"
            style={{ width: 100 }}
            min={1}
            max={65535}
            value={port}
            onChange={(e) => setPort(e.target.value)}
            aria-label="Port"
          />

          <button type="button" className="btn btn-primary" disabled={running || !backendOnline} onClick={handleRun}>
            <Play size={14} />
            <span>{running ? 'Running...' : 'Run TLS Scan'}</span>
          </button>
        </div>

        {resultMsg && (
          <div className={`banner ${resultMsg.type}`}>
            <span>{resultMsg.text}</span>
          </div>
        )}

        {!scannerMeta.available && (
          <pre className="code-block" style={{ marginTop: 12 }}>{scannerMeta.install_hint}</pre>
        )}
      </section>

      {summary.suites.length > 0 && (
        <section className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Observed Cipher Suites</h3>
              <p className="card-subtitle">Extracted from TLS findings metadata</p>
            </div>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            {summary.suites.map((suite) => (
              <span key={suite} className="badge badge-tls mono">{suite}</span>
            ))}
          </div>
        </section>
      )}

      <UnifiedFindingsTable
        findings={findings}
        onInspect={onInspect}
        showSourceFilter={false}
        title="TLS Findings"
        subtitle="Protocol versions, cipher suites, KEX groups, and certificate signatures."
        emptyMessage="No TLS findings loaded yet. Run Member 3 tls-sniffer or import tls_findings.json under Settings."
      />
    </div>
  );
}
