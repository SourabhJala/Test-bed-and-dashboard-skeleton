import React, { useMemo, useState } from 'react';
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
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Database,
  FileCode2,
  FileJson,
  FlaskConical,
  GlobeLock,
  Info,
  KeyRound,
  Layers,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
  XCircle,
} from 'lucide-react';
import { SEVERITY_COLORS, SEVERITY_ORDER, algorithmFamily } from '../utils/crypto';
import UnifiedFindingsTable from '../components/UnifiedFindingsTable';

const HERO_STAGES = [
  {
    idx: '01',
    id: 'ast',
    name: 'Source AST Extraction',
    desc: 'Rust / Tree-sitter static code analysis',
    target: 'ast',
  },
  {
    idx: '02',
    id: 'binary',
    name: 'ELF Binary Inspection',
    desc: 'Symbol table & byte-pattern matching',
    target: 'binary',
  },
  {
    idx: '03',
    id: 'tls',
    name: 'TLS Wire Telemetry',
    desc: 'Passive handshake & cipher dissection',
    target: 'tls',
  },
  {
    idx: '04',
    id: 'reports',
    name: 'CBOM & Ground Truth',
    desc: 'CycloneDX 1.6 & answers.json P/R/F1',
    target: 'reports',
  },
];

const KEY_CAPABILITIES = [
  {
    icon: Layers,
    title: 'Multi-Schema Normalization',
    desc: 'Parses Member 1 AST, Member 2 ELF reports, Member 3 TLS arrays, and CycloneDX 1.6 CBOM into one unified contract.',
  },
  {
    icon: ShieldAlert,
    title: 'Policy-Aligned Risk Engine',
    desc: 'Classifies DES, RC4, MD5, SHA-1, weak RSA, and legacy TLS versions with actionable remediation guidance.',
  },
  {
    icon: FlaskConical,
    title: 'Ground-Truth Benchmarking',
    desc: 'Strict bipartite matching against answers.json calculates exact Precision, Recall, F1, and explicit duplicates.',
  },
  {
    icon: FileJson,
    title: 'Decision-Ready Exports',
    desc: 'One-click JSON, CSV, CycloneDX 1.6 CBOM, validation metrics, and self-contained HTML security reports.',
  },
];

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
  const [heroStageIdx, setHeroStageIdx] = useState(0);
  const [activeScannerTab, setActiveScannerTab] = useState('ast');
  const [activeVNode, setActiveVNode] = useState(4);

  const stats = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 };
    const assets = new Set();
    const bySource = { ast: 0, binary: 0, tls: 0 };
    const algMap = {};
    let pqcRisk = 0;

    for (const f of findings) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      bySource[f.source] = (bySource[f.source] || 0) + 1;
      const fam = algorithmFamily(f.algorithm);
      assets.add(`${fam}:${f.key_size ?? 'na'}`);
      algMap[fam] = (algMap[fam] || 0) + 1;
      if (['RSA', 'ECDSA', 'ECDH', 'DH'].includes(fam)) pqcRisk += 1;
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
      { name: 'AST (M1)', count: bySource.ast, fill: '#38bdf8' },
      { name: 'Binary (M2)', count: bySource.binary, fill: '#a78bfa' },
      { name: 'TLS (M3)', count: bySource.tls, fill: '#1fd89a' },
    ];

    return {
      total: findings.length,
      assetsCount: assets.size,
      bySource,
      pqcRisk,
      counts,
      algorithmData,
      severityData,
      scannerData,
    };
  }, [findings]);

  const vModelStages = useMemo(
    () => [
      {
        num: '01',
        label: 'Target Scope',
        metric: '4 beds',
        title: 'Controlled Testbed Definition',
        desc: 'Allowlisted Java payment, Python auth, C/OpenSSL ELF, and loopback TLS targets isolate benchmarking runs safely.',
        page: 'testbed',
      },
      {
        num: '02',
        label: 'AST Parse',
        metric: `${stats.bySource.ast} hits`,
        title: 'Member 1 Source Code Scan',
        desc: 'Rust tree-sitter scanner extracts API invocations, cipher modes, padding, and static key sizes directly from source files.',
        page: 'ast',
      },
      {
        num: '03',
        label: 'ELF Inspect',
        metric: `${stats.bySource.binary} hits`,
        title: 'Member 2 Binary Scan',
        desc: 'Rust goblin adapter inspects compiled ELF symbols, S-boxes, and OIDs without modifying the upstream scanner crate.',
        page: 'binary',
      },
      {
        num: '04',
        label: 'TLS Wire',
        metric: `${stats.bySource.tls} hits`,
        title: 'Member 3 Handshake Capture',
        desc: 'Go gopacket sniffer parses offline PCAP traces or bounded live loopback captures for cipher suites and KEX groups.',
        page: 'tls',
      },
      {
        num: '05',
        label: 'Normalize',
        metric: `${stats.total} unified`,
        title: 'Unified Schema Normalization',
        desc: 'Maps heterogeneous scanner JSON outputs into a single canonical finding schema while preserving raw evidence.',
        page: 'findings',
      },
      {
        num: '06',
        label: 'Risk Policy',
        metric: `${stats.counts.critical + stats.counts.high} risky`,
        title: 'Deterministic Risk Scoring',
        desc: 'Evaluates every normalized asset against policy rules aligned with Member 3 policy.yaml to assign severity & advice.',
        page: 'findings',
      },
      {
        num: '07',
        label: 'Ground Truth',
        metric: 'P / R / F1',
        title: 'answers.json Validation',
        desc: 'Greedy bipartite matching verifies source, canonical algorithm family, key size, and normalized location.',
        page: 'reports',
      },
      {
        num: '08',
        label: 'CBOM Export',
        metric: 'CDX 1.6',
        title: 'Compliance & Reporting',
        desc: 'Generates CycloneDX 1.6 CBOM, JSON, CSV, validation telemetry, and HTML reports for downstream security review.',
        page: 'reports',
      },
      {
        num: '09',
        label: 'Remediate',
        metric: `${stats.pqcRisk} PQC`,
        title: 'Migration & PQC Readiness',
        desc: 'Flags weak primitives and quantum-vulnerable public-key usage so engineering teams can prioritize upgrades.',
        page: 'reports',
      },
    ],
    [stats]
  );

  const domainTiles = [
    {
      title: 'AST Analysis',
      meta: `${stats.bySource.ast} findings`,
      icon: FileCode2,
      page: 'ast',
    },
    {
      title: 'ELF Binary',
      meta: `${stats.bySource.binary} findings`,
      icon: Cpu,
      page: 'binary',
    },
    {
      title: 'TLS Wire',
      meta: `${stats.bySource.tls} findings`,
      icon: GlobeLock,
      page: 'tls',
    },
    {
      title: 'PQC Exposure',
      meta: `${stats.pqcRisk} ${stats.pqcRisk === 1 ? 'asset' : 'assets'}`,
      icon: KeyRound,
      page: 'findings',
    },
    {
      title: 'Risk Posture',
      meta: `${stats.counts.critical} critical`,
      icon: ShieldAlert,
      page: 'findings',
    },
    {
      title: 'Ground Truth',
      meta: 'answers.json',
      icon: ShieldCheck,
      page: 'reports',
    },
  ];

  const activeScanner =
    scanners.find((s) => s.id === activeScannerTab) || scanners[0] || {
      id: 'ast',
      name: 'Member 1 AST Scanner',
      language: 'Rust (tree-sitter)',
      available: false,
      install_hint: '',
    };

  const activeStage = vModelStages[activeVNode] || vModelStages[0];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 26 }}>
      {/* Contextual status notices */}
      {isDemoMode && (
        <div className="banner warn">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Info size={16} />
            <span>
              <strong>DEMO DATA:</strong> Showing curated preview findings aligned with the CryptoBOM-Guard schema. Import scanner JSON or run scans via the backend API for live data.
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
              FastAPI backend is offline at <code>/api</code>. Client-side normalization, filtering, validation, and CSV/JSON/CBOM exports remain active.
            </span>
          </div>
        </div>
      )}

      {/* 1. HERO SECTION (ZeBeyond Asymmetric 2-Column) */}
      <section className="ze-hero">
        <div>
          <span className="eyebrow accent">
            <ShieldCheck size={13} />
            <span>Cryptographic Intelligence Platform · Member 4</span>
          </span>
          <h1 className="ze-hero-title">
            Audit and validate <span className="text-mint">crypto systems</span> fast
          </h1>
          <p className="ze-hero-sub">
            Central integration console uniting static AST scanning, ELF binary inspection, and passive TLS handshake telemetry into one normalized, ground-truth validated Cryptographic Bill of Materials.
          </p>
          <div className="ze-hero-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onNavigate('findings')}
            >
              <span>Explore Findings</span>
              <ArrowRight size={15} />
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => onNavigate('settings')}
            >
              <Upload size={14} />
              <span>Import Scanner JSON</span>
            </button>
          </div>
        </div>

        {/* Right: Interactive Angled V-Model Stage Preview */}
        <div className="ze-hero-preview">
          <div className="ze-hero-preview-header">
            <span className="eyebrow">
              <Database size={12} />
              <span>Live Pipeline Stages</span>
            </span>
            <span className="badge badge-safe">
              {stats.total} Normalized
            </span>
          </div>

          <div className="ze-hero-stages">
            {HERO_STAGES.map((stage, idx) => {
              const scMeta = scanners.find((s) => s.id === stage.id);
              const badgeText =
                stage.id === 'reports'
                  ? 'CDX 1.6'
                  : `${stats.bySource[stage.id] ?? 0} hits`;
              return (
                <button
                  key={stage.id}
                  type="button"
                  className={`ze-hero-stage ${heroStageIdx === idx ? 'active' : ''}`}
                  onMouseEnter={() => setHeroStageIdx(idx)}
                  onClick={() => onNavigate(stage.target)}
                >
                  <div className="ze-hero-stage-left">
                    <span className="ze-hero-stage-idx">{stage.idx}</span>
                    <div>
                      <div className="ze-hero-stage-name">{stage.name}</div>
                      <span className="ze-hero-stage-desc">{stage.desc}</span>
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="badge" style={{ fontSize: '0.62rem' }}>
                      {badgeText}
                    </span>
                    {scMeta && (
                      <span
                        className={`status-dot ${scMeta.available ? 'online' : 'offline'}`}
                        title={scMeta.available ? 'Executable ready' : 'Unavailable'}
                      />
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* 2. 6-COLUMN DOMAIN ARCHITECTURE STRIP */}
      <section className="ze-domain-strip" aria-label="Cryptographic Analysis Domains">
        {domainTiles.map((tile) => {
          const Icon = tile.icon;
          return (
            <button
              key={tile.title}
              type="button"
              className="ze-domain-tile"
              onClick={() => onNavigate(tile.page)}
            >
              <div className="ze-domain-icon">
                <Icon size={17} strokeWidth={1.75} />
              </div>
              <div>
                <div className="ze-domain-title">{tile.title}</div>
                <div className="ze-domain-meta">
                  <span>{tile.meta}</span>
                  <ArrowRight size={12} color="var(--accent)" />
                </div>
              </div>
            </button>
          );
        })}
      </section>

      {/* 3. HYBRID LIGHT-MODE BAND (Solution Tabs + 03 KEY CAPABILITIES) */}
      <section className="ze-light-band" aria-label="Scanner Integrations and Capabilities">
        <div className="ze-solution-tabs" role="tablist">
          {[
            { id: 'ast', idx: '01', label: 'AST Scanner', owner: 'Member 1' },
            { id: 'binary', idx: '02', label: 'Binary Scanner', owner: 'Member 2' },
            { id: 'tls', idx: '03', label: 'TLS Sniffer', owner: 'Member 3' },
          ].map((tab) => {
            const sc = scanners.find((s) => s.id === tab.id);
            const active = activeScannerTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                className={`ze-solution-tab ${active ? 'active' : ''}`}
                onClick={() => setActiveScannerTab(tab.id)}
              >
                <div>
                  <span className="ze-tab-idx">{tab.idx} /</span>
                  <span className="ze-tab-title">{tab.label}</span>
                  <div style={{ fontSize: '0.7rem', opacity: 0.72, marginTop: 2 }}>
                    {tab.owner} · {stats.bySource[tab.id] || 0} finding(s)
                  </div>
                </div>
                <span
                  className={`status-dot ${sc?.available ? 'online' : 'offline'}`}
                  title={sc?.available ? 'Ready' : 'Not configured'}
                />
              </button>
            );
          })}
        </div>

        <div className="ze-light-detail">
          <div>
            <span className="eyebrow dark">
              <Terminal size={12} />
              <span>02 / ACTIVE ADAPTER</span>
            </span>
            <h2 className="ze-light-heading">
              {activeScanner.name} —{' '}
              <span className="text-mint-dark">
                {activeScanner.available ? 'Ready to run' : 'Setup required'}
              </span>
            </h2>
            <p className="ze-light-copy">
              {activeScanner.status_reason ||
                (backendOnline
                  ? 'Adapter status synced from the FastAPI backend.'
                  : 'Connect the FastAPI backend to probe local scanner binaries.')}
            </p>
            <div className="toolbar">
              <button
                type="button"
                className="btn btn-dark-light"
                onClick={() => onNavigate(activeScanner.id)}
              >
                <span>Open {activeScanner.id.toUpperCase()} Console</span>
                <ArrowRight size={14} />
              </button>
              <span
                className={`badge ${activeScanner.available ? 'badge-safe' : 'badge-medium'}`}
                style={{
                  background: activeScanner.available ? '#dcfce7' : '#fef3c7',
                  borderColor: activeScanner.available ? '#86efac' : '#fcd34d',
                  color: activeScanner.available ? '#065f46' : '#92400e',
                }}
              >
                {activeScanner.available ? (
                  <>
                    <CheckCircle2 size={11} /> Executable Ready
                  </>
                ) : (
                  <>
                    <XCircle size={11} /> Unavailable
                  </>
                )}
              </span>
            </div>
          </div>

          <div className="ze-light-terminal">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="eyebrow" style={{ color: '#9ba6a2' }}>
                {activeScanner.language}
              </span>
              <span className="mono" style={{ fontSize: '0.67rem', color: 'var(--accent)' }}>
                CLI TEMPLATE
              </span>
            </div>
            <pre
              className="code-block"
              style={{ background: '#070b0a', borderColor: 'rgba(255,255,255,0.08)' }}
            >
              {activeScanner.command_template || `${activeScanner.id}-scanner <target>`}
            </pre>
            <div className="text-sm" style={{ color: '#8fa09a' }}>
              {activeScanner.executable
                ? `Detected: ${activeScanner.executable}`
                : 'Build the external crate/module or set CRYPTOBOM_*_BIN to enable live execution.'}
            </div>
          </div>
        </div>

        {/* 03 KEY CAPABILITIES */}
        <div style={{ paddingTop: 6, borderTop: '1px solid var(--light-border)' }}>
          <div style={{ marginBottom: 14 }}>
            <span className="eyebrow dark">03 KEY CAPABILITIES</span>
            <h3 style={{ margin: '4px 0 0', fontSize: '1.15rem', fontWeight: 600, color: 'var(--light-text)', letterSpacing: '-0.02em' }}>
              Behind the platform — core intelligence engines
            </h3>
          </div>
          <div className="ze-cap-grid">
            {KEY_CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              return (
                <div key={cap.title} className="ze-cap-card">
                  <div className="ze-cap-icon">
                    <Icon size={17} strokeWidth={1.85} />
                  </div>
                  <h4 className="ze-cap-title">{cap.title}</h4>
                  <p className="ze-cap-desc">{cap.desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 4. INTERACTIVE V-MODEL ENGINEERING WORKFLOW */}
      <section className="ze-vmodel-section" aria-label="Cryptographic Audit V-Model Workflow">
        <div className="ze-section-head">
          <div>
            <span className="eyebrow accent">THE AUDIT PHASE</span>
            <h2 className="ze-section-title">
              End-to-end <span className="text-mint">cryptographic workflow</span> — from code to CBOM
            </h2>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => onNavigate(activeStage.page)}>
            <span>Open {activeStage.label}</span>
            <ArrowRight size={13} />
          </button>
        </div>

        <div className="ze-vmodel-tooltip">
          <div style={{ maxWidth: 740 }}>
            <div className="eyebrow accent" style={{ marginBottom: 4 }}>
              STAGE {activeStage.num} · {activeStage.metric}
            </div>
            <div style={{ fontSize: '1rem', fontWeight: 600, marginBottom: 4 }}>
              {activeStage.title}
            </div>
            <div className="text-sm" style={{ color: 'var(--text-secondary)' }}>
              {activeStage.desc}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => onNavigate(activeStage.page)}
          >
            <span>Inspect Stage</span>
            <ArrowRight size={13} />
          </button>
        </div>

        <div className="ze-vmodel-track">
          {vModelStages.map((stage, idx) => (
            <button
              key={stage.num}
              type="button"
              className={`ze-vnode ${activeVNode === idx ? 'active' : ''}`}
              onClick={() => setActiveVNode(idx)}
            >
              <span className="ze-vnode-num">{stage.num}</span>
              <span className="ze-vnode-label">{stage.label}</span>
              <span className="ze-vnode-metric">{stage.metric}</span>
            </button>
          ))}
        </div>
      </section>

      {/* 5. WHY SECTION + 2x2 HAIRLINE-DIVIDED BENTO KPI GRID */}
      <section className="ze-bento-split">
        <div className="ze-bento-narrative">
          <span className="eyebrow accent">WHY CRYPTOBOM-GUARD</span>
          <h2 className="ze-section-title" style={{ margin: 0 }}>
            Accelerate crypto <span className="text-mint">compliance</span> with confidence
          </h2>
          <p className="text-sm" style={{ color: 'var(--text-secondary)', margin: 0, lineHeight: 1.65 }}>
            Every finding across source code, compiled binaries, and TLS handshakes is scored deterministically against policy rules and benchmarked against ground truth—eliminating blind spots before migration.
          </p>
          <div className="toolbar" style={{ marginTop: 4 }}>
            <button type="button" className="btn btn-primary" onClick={() => onNavigate('reports')}>
              <span>View Validation Report</span>
              <ArrowRight size={14} />
            </button>
            <button type="button" className="btn" onClick={() => onNavigate('testbed')}>
              <span>Open Testbed</span>
            </button>
          </div>
        </div>

        <div className="ze-bento-grid">
          <div className="ze-bento-cell">
            <span className="ze-bento-label">Crypto Assets</span>
            <span className="ze-bento-value" style={{ color: 'var(--accent)' }}>
              {stats.assetsCount}
            </span>
            <span className="ze-bento-note">Distinct algorithm / key-size pairs</span>
          </div>

          <div className="ze-bento-cell">
            <span className="ze-bento-label">Total Findings</span>
            <span className="ze-bento-value">{stats.total}</span>
            <span className="ze-bento-note">
              {stats.bySource.ast} AST · {stats.bySource.binary} Binary · {stats.bySource.tls} TLS
            </span>
          </div>

          <div className="ze-bento-cell">
            <span className="ze-bento-label">Critical / High Risk</span>
            <span className="ze-bento-value" style={{ color: 'var(--sev-critical)' }}>
              {stats.counts.critical + stats.counts.high}
            </span>
            <span className="ze-bento-note">
              {stats.counts.critical} critical · {stats.counts.high} high severity
            </span>
          </div>

          <div className="ze-bento-cell">
            <span className="ze-bento-label">Low / Safe Baseline</span>
            <span className="ze-bento-value" style={{ color: 'var(--sev-safe)' }}>
              {stats.counts.low + stats.counts.safe}
            </span>
            <span className="ze-bento-note">
              {stats.counts.medium} medium (quantum-vulnerable PKI)
            </span>
          </div>
        </div>
      </section>

      {/* 6. ANALYTICS CHARTS */}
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
                <BarChart
                  data={stats.algorithmData}
                  margin={{ top: 10, right: 12, left: 0, bottom: 4 }}
                  barCategoryGap="28%"
                >
                  <CartesianGrid stroke="rgba(255,255,255,0.06)" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: '#9ba6a2', fontSize: 10 }}
                    axisLine={{ stroke: 'rgba(255,255,255,0.1)' }}
                    tickLine={false}
                    interval={0}
                  />
                  <YAxis
                    width={28}
                    allowDecimals={false}
                    tick={{ fill: '#9ba6a2', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(31,216,154,0.06)' }}
                    contentStyle={{ background: '#0c1210', border: '1px solid rgba(31,216,154,0.35)', borderRadius: 8, color: '#f2f5f4' }}
                  />
                  <Bar
                    dataKey="count"
                    fill="#1fd89a"
                    radius={[5, 5, 0, 0]}
                    maxBarSize={38}
                    isAnimationActive={false}
                  />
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
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="chart-box" style={{ height: 196 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={stats.severityData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={52}
                      outerRadius={78}
                      paddingAngle={3}
                      stroke="#0f1614"
                      strokeWidth={2}
                      isAnimationActive={false}
                    >
                      {stats.severityData.map((entry) => (
                        <Cell key={entry.key} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ background: '#0c1210', border: '1px solid rgba(31,216,154,0.35)', borderRadius: 8, color: '#f2f5f4' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'center', gap: 8 }}>
                {stats.severityData.map((entry) => (
                  <span
                    key={entry.key}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                      padding: '3px 9px',
                      borderRadius: 999,
                      border: '1px solid var(--border)',
                      background: 'rgba(255,255,255,0.03)',
                      fontSize: '0.7rem',
                      fontFamily: 'var(--font-mono)',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    <span style={{ width: 7, height: 7, borderRadius: '50%', background: entry.color }} />
                    <span>{entry.name}</span>
                    <strong style={{ color: 'var(--text-primary)' }}>{entry.value}</strong>
                  </span>
                ))}
              </div>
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
              <BarChart
                data={stats.scannerData}
                margin={{ top: 10, right: 12, left: 0, bottom: 4 }}
                barCategoryGap="28%"
              >
                <CartesianGrid stroke="rgba(255,255,255,0.06)" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="name"
                  tick={{ fill: '#9ba6a2', fontSize: 11 }}
                  axisLine={{ stroke: 'rgba(255,255,255,0.1)' }}
                  tickLine={false}
                  interval={0}
                />
                <YAxis
                  width={28}
                  allowDecimals={false}
                  tick={{ fill: '#9ba6a2', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(31,216,154,0.06)' }}
                  contentStyle={{ background: '#0c1210', border: '1px solid rgba(31,216,154,0.35)', borderRadius: 8, color: '#f2f5f4' }}
                />
                <Bar
                  dataKey="count"
                  radius={[5, 5, 0, 0]}
                  maxBarSize={48}
                  isAnimationActive={false}
                >
                  {stats.scannerData.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* 7. RECENT SCAN EXECUTIONS */}
      <section className="card">
        <div className="card-header">
          <div>
            <span className="eyebrow">04 / TELEMETRY LOG</span>
            <h3 className="card-title" style={{ marginTop: 4 }}>Recent Scan Executions</h3>
            <p className="card-subtitle">Recorded adapter runs from the FastAPI backend</p>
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
                    <td className="mono">{s.findings_count}</td>
                    <td className="mono text-sm">{s.duration_ms} ms</td>
                    <td className="muted text-sm">{new Date(s.finished_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 8. UNIFIED FINDINGS CATALOG */}
      <UnifiedFindingsTable
        findings={findings}
        onInspect={onInspect}
        searchQuery={searchQuery}
        onSearchChange={onSearchChange}
        title="Findings Catalog"
        subtitle="Filterable across AST, Binary, and TLS cryptographic sources."
      />
    </div>
  );
}
