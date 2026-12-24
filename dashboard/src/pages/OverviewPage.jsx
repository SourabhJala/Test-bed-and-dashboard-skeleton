import React, { useMemo } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import { CheckCircle2, XCircle, Activity, Info } from 'lucide-react';
import { SEVERITY_COLORS, SEVERITY_ORDER, algorithmFamily } from '../utils/crypto';
import UnifiedFindingsTable from '../components/UnifiedFindingsTable';

export default function OverviewPage({
  findings,
  scanners,
  scans,
  isDemoMode,
  backendOnline,
  searchQuery,
  onSearchChange,
  onInspect,
  onNavigate,
}) {
  const stats = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 };
    const assets = new Set();
    const bySource = { ast: 0, binary: 0, tls: 0 };
    const algMap = {};

    for (const f of findings) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      bySource[f.source] = (bySource[f.source] || 0) + 1;
      const fam = algorithmFamily(f.algorithm);
      assets.add(`${fam}:${f.key_size ?? 'na'}`);
      algMap[fam] = (algMap[fam] || 0) + 1;
    }

    const algorithmData = Object.entries(algMap)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    const severityData = SEVERITY_ORDER.map((sev) => ({
      name: sev.charAt(0).toUpperCase() + sev.slice(1),
      key: sev,
      value: counts[sev] || 0,
      color: SEVERITY_COLORS[sev],
    })).filter((d) => d.value > 0);

    const scannerData = [
      { name: 'AST (M1)', count: bySource.ast, fill: '#3b82f6' },
      { name: 'Binary (M2)', count: bySource.binary, fill: '#a855f7' },
      { name: 'TLS (M3)', count: bySource.tls, fill: '#22d3ee' },
    ];

    return {
      total: findings.length,
      assetsCount: assets.size,
      counts,
      algorithmData,
      severityData,
      scannerData,
    };
  }, [findings]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {isDemoMode && (
        <div className="banner warn">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Info size={16} />
            <span>
              <strong>DEMO DATA:</strong> Displaying curated preview findings aligned with the CryptoBOM-Guard schema. Import real scanner JSON or run scans via the backend API to view live results.
            </span>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => onNavigate('settings')}>
            Import JSON
          </button>
        </div>
      )}

      {!backendOnline && (
        <div className="banner info">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Activity size={16} />
            <span>
              FastAPI backend is not reachable at <code>/api</code>. Client-side JSON import, normalization, filtering, validation, and CSV/JSON exports remain fully functional.
            </span>
          </div>
        </div>
      )}

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-top"><span className="kpi-label">Crypto Assets</span></div>
          <div className="kpi-value" style={{ color: 'var(--accent)' }}>{stats.assetsCount}</div>
          <div className="kpi-note">Distinct algorithm/key-size pairs</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top"><span className="kpi-label">Total Findings</span></div>
          <div className="kpi-value">{stats.total}</div>
          <div className="kpi-note">Across AST, Binary &amp; TLS</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top"><span className="kpi-label">Critical</span></div>
          <div className="kpi-value" style={{ color: 'var(--sev-critical)' }}>{stats.counts.critical}</div>
          <div className="kpi-note">DES, RC4, NULL, RSA &lt; 2048</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top"><span className="kpi-label">High</span></div>
          <div className="kpi-value" style={{ color: 'var(--sev-high)' }}>{stats.counts.high}</div>
          <div className="kpi-note">MD5, SHA-1, 3DES, TLS &lt; 1.2</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top"><span className="kpi-label">Medium</span></div>
          <div className="kpi-value" style={{ color: 'var(--sev-medium)' }}>{stats.counts.medium}</div>
          <div className="kpi-note">Quantum-vulnerable PKI</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-top"><span className="kpi-label">Low / Safe</span></div>
          <div className="kpi-value" style={{ color: 'var(--sev-safe)' }}>{stats.counts.low + stats.counts.safe}</div>
          <div className="kpi-note">{stats.counts.low} low · {stats.counts.safe} safe</div>
        </div>
      </div>

      {/* Scanner Integration Status */}
      <div className="grid-3">
        {scanners.map((sc) => (
          <div className="scanner-card" key={sc.id}>
            <div className="scanner-card-top">
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>{sc.name}</div>
                <div className="muted text-sm">{sc.language}</div>
              </div>
              {sc.available ? (
                <span className="badge badge-safe"><CheckCircle2 size={11} /> Ready</span>
              ) : (
                <span className="badge badge-medium"><XCircle size={11} /> Unavailable</span>
              )}
            </div>
            <div className="text-sm muted">
              {sc.status_reason || (backendOnline ? 'Status checked via backend.' : 'Connect backend to detect executable.')}
            </div>
            <div className="toolbar" style={{ marginTop: 'auto' }}>
              <button type="button" className="btn btn-sm" onClick={() => onNavigate(sc.id)}>
                Open Console
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Charts */}
      <div className="grid-3">
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Algorithm Distribution</h3>
              <p className="card-subtitle">Normalized canonical families</p>
            </div>
          </div>
          {stats.algorithmData.length === 0 ? (
            <div className="chart-empty">No findings loaded</div>
          ) : (
            <div className="chart-box">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.algorithmData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={{ stroke: '#1e293b' }} />
                  <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} />
                  <Tooltip contentStyle={{ background: '#0b101b', border: '1px solid #2c3b52', borderRadius: 6, color: '#f1f5f9' }} />
                  <Bar dataKey="count" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Severity Breakdown</h3>
              <p className="card-subtitle">Risk-engine policy classification</p>
            </div>
          </div>
          {stats.severityData.length === 0 ? (
            <div className="chart-empty">No findings loaded</div>
          ) : (
            <div className="chart-box">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={stats.severityData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={2}>
                    {stats.severityData.map((entry) => (
                      <Cell key={entry.key} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ background: '#0b101b', border: '1px solid #2c3b52', borderRadius: 6, color: '#f1f5f9' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Scanner-wise Findings</h3>
              <p className="card-subtitle">Contribution by team member</p>
            </div>
          </div>
          <div className="chart-box">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats.scannerData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={{ stroke: '#1e293b' }} />
                <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} />
                <Tooltip contentStyle={{ background: '#0b101b', border: '1px solid #2c3b52', borderRadius: 6, color: '#f1f5f9' }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {stats.scannerData.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Scans */}
      <section className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Recent Scan Executions</h3>
            <p className="card-subtitle">Recorded adapter runs from the backend API</p>
          </div>
        </div>
        {scans.length === 0 ? (
          <div className="empty-state">
            No live scan executions recorded yet. Trigger a scan from AST Scanner, Binary Scanner, or TLS Intelligence when the scanner executable is installed.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Scan ID</th>
                  <th>Scanner</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Duration</th>
                  <th>Finished</th>
                </tr>
              </thead>
              <tbody>
                {scans.slice(0, 8).map((s) => (
                  <tr key={s.id}>
                    <td className="mono text-sm">{s.id}</td>
                    <td><span className={`badge badge-${s.scanner_id}`}>{s.scanner_id}</span></td>
                    <td className="mono text-sm">{s.target}</td>
                    <td>
                      <span className={`badge ${s.status === 'completed' ? 'badge-safe' : s.status === 'unavailable' ? 'badge-medium' : 'badge-critical'}`}>
                        {s.status}
                      </span>
                    </td>
                    <td>{s.findings_count}</td>
                    <td className="mono text-sm">{s.duration_ms} ms</td>
                    <td className="muted text-sm">{new Date(s.finished_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <UnifiedFindingsTable
        findings={findings}
        onInspect={onInspect}
        searchQuery={searchQuery}
        onSearchChange={onSearchChange}
        title="Findings Snapshot"
        subtitle="Filterable across all cryptographic sources."
      />
    </div>
  );
}
