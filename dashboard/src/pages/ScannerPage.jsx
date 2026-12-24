import React, { useState } from 'react';
import { Play, AlertCircle, CheckCircle2, ExternalLink } from 'lucide-react';
import { api } from '../services/api';
import UnifiedFindingsTable from '../components/UnifiedFindingsTable';

export default function ScannerPage({
  scannerId,
  scannerMeta,
  findings,
  backendOnline,
  onInspect,
  onScanCompleted,
}) {
  const isAst = scannerId === 'ast';
  const [targetPath, setTargetPath] = useState(isAst ? 'testbed' : 'testbed/binary/crypto_demo');
  const [running, setRunning] = useState(false);
  const [resultMsg, setResultMsg] = useState(null);

  const presets = isAst
    ? ['testbed', 'testbed/payment', 'testbed/auth']
    : ['testbed/binary/crypto_demo', 'testbed/binary/crypto_demo.c'];

  const handleRunScan = async () => {
    setRunning(true);
    setResultMsg(null);
    try {
      const data = isAst
        ? await api.runAstScan(targetPath)
        : await api.runBinaryScan(targetPath);
      setResultMsg({
        type: 'ok',
        text: `Scan ${data.scan.id} completed (${data.findings.length} finding(s), ${data.scan.duration_ms} ms).`,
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
      <section className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">{scannerMeta.name}</h3>
            <p className="card-subtitle">
              {scannerMeta.language} ·{' '}
              <a href={scannerMeta.repository} target="_blank" rel="noreferrer">
                View Repository <ExternalLink size={11} style={{ verticalAlign: 'middle' }} />
              </a>
            </p>
          </div>
          {scannerMeta.available ? (
            <span className="badge badge-safe"><CheckCircle2 size={11} /> Executable Ready</span>
          ) : (
            <span className="badge badge-medium"><AlertCircle size={11} /> Unavailable</span>
          )}
        </div>

        <p className="text-sm muted" style={{ marginTop: 0 }}>
          {scannerMeta.status_reason || 'Backend unavailable — connect FastAPI server to run external scanner binaries.'}
        </p>

        <div className="toolbar" style={{ marginBottom: 12 }}>
          <input
            type="text"
            className="input mono"
            style={{ minWidth: 290, flex: '1 1 280px' }}
            value={targetPath}
            onChange={(e) => setTargetPath(e.target.value)}
            placeholder={isAst ? 'testbed/auth' : 'testbed/binary/crypto_demo'}
            aria-label="Target path"
          />
          {presets.map((p) => (
            <button key={p} type="button" className="btn btn-sm" onClick={() => setTargetPath(p)}>
              {p}
            </button>
          ))}
          <button
            type="button"
            className="btn btn-primary"
            disabled={running || !backendOnline || !targetPath.trim()}
            onClick={handleRunScan}
          >
            <Play size={14} />
            <span>{running ? 'Scanning...' : `Run ${isAst ? 'AST' : 'Binary'} Scan`}</span>
          </button>
        </div>

        {resultMsg && (
          <div className={`banner ${resultMsg.type}`}>
            <span>{resultMsg.text}</span>
          </div>
        )}

        {!scannerMeta.available && (
          <div style={{ marginTop: 12 }}>
            <div className="text-sm muted" style={{ marginBottom: 6 }}>
              Setup command (external scanner repository is not bundled or modified):
            </div>
            <pre className="code-block">{scannerMeta.install_hint}</pre>
          </div>
        )}

        {scannerMeta.known_notes && scannerMeta.known_notes.length > 0 && (
          <ul className="text-sm muted" style={{ margin: '12px 0 0', paddingLeft: 18 }}>
            {scannerMeta.known_notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        )}
      </section>

      <UnifiedFindingsTable
        findings={findings}
        onInspect={onInspect}
        showSourceFilter={false}
        title={isAst ? 'AST Source Findings' : 'Binary Findings'}
        subtitle={
          isAst
            ? 'Source file, line number, algorithm, key size, and confidence.'
            : 'Binary path, ELF symbol/byte-pattern offset, algorithm, and confidence.'
        }
        emptyMessage={
          isAst
            ? 'No AST findings loaded yet. Run Member 1 ast-scanner or import ast_findings.json under Settings.'
            : 'No binary findings loaded yet. Run Member 2 binary-scanner or import binary_findings.json under Settings.'
        }
      />
    </div>
  );
}
