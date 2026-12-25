import React, { useCallback, useEffect, useMemo, useState } from 'react';
import Topbar from './components/Topbar';
import FindingDetailDrawer from './components/FindingDetailDrawer';
import UnifiedFindingsTable from './components/UnifiedFindingsTable';
import OverviewPage from './pages/OverviewPage';
import ScannerPage from './pages/ScannerPage';
import TlsPage from './pages/TlsPage';
import TestbedPage from './pages/TestbedPage';
import ReportsPage from './pages/ReportsPage';
import SettingsPage from './pages/SettingsPage';
import { api } from './services/api';
import { SAMPLE_FINDINGS } from './data/sampleFindings';
import {
  FALLBACK_TESTBED_TARGETS,
  SCANNER_META,
  normalizeClientPayload,
} from './utils/crypto';

const INITIAL_DEMO_FINDINGS = normalizeClientPayload(SAMPLE_FINDINGS, 'demo').findings;

const PAGE_HEADERS = {
  ast: {
    eyebrow: '01 / STATIC SOURCE ANALYSIS',
    title: 'AST Scanner',
    accent: 'Console',
    subtitle: 'Member 1 · Tree-sitter cryptographic API & key-size detection across source trees.',
  },
  binary: {
    eyebrow: '02 / ELF INSPECTION',
    title: 'Binary Scanner',
    accent: 'Console',
    subtitle: 'Member 2 · Compiled ELF symbol and byte-pattern analysis powered by Rust / goblin.',
  },
  tls: {
    eyebrow: '03 / WIRE INTELLIGENCE',
    title: 'TLS Handshake',
    accent: 'Analyzer',
    subtitle: 'Member 3 · Protocol versions, cipher suites, key-exchange groups, and certificates.',
  },
  findings: {
    eyebrow: '04 / UNIFIED CATALOG',
    title: 'Cryptographic',
    accent: 'Findings',
    subtitle: 'Filter, sort, and inspect normalized findings across AST, Binary, and TLS scanners.',
  },
  testbed: {
    eyebrow: '05 / BENCHMARK TARGETS',
    title: 'Vulnerable',
    accent: 'Testbed',
    subtitle: 'Controlled local educational targets compared directly against answers.json.',
  },
  reports: {
    eyebrow: '06 / GROUND TRUTH & EXPORTS',
    title: 'Reports &',
    accent: 'Validation',
    subtitle: 'Strict P/R/F1 benchmarking, algorithm inventory, and CycloneDX 1.6 CBOM exports.',
  },
  settings: {
    eyebrow: '07 / SYSTEM INTEGRATION',
    title: 'Platform',
    accent: 'Settings',
    subtitle: 'Import scanner JSON/CBOM payloads and monitor FastAPI backend connectivity.',
  },
};

export default function App() {
  const [activePage, setActivePage] = useState('overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedFinding, setSelectedFinding] = useState(null);

  const [backendOnline, setBackendOnline] = useState(false);
  const [backendHealth, setBackendHealth] = useState(null);
  const [refreshing, setRefreshing] = useState(false);

  const [scanners, setScanners] = useState(
    SCANNER_META.map((m) => ({
      ...m,
      available: false,
      executable: null,
      status_reason: 'Checking backend availability...',
    }))
  );
  const [scans, setScans] = useState([]);
  const [realFindings, setRealFindings] = useState([]);
  const [isDemoMode, setIsDemoMode] = useState(true);
  const [localImported, setLocalImported] = useState([]);
  const [validationData, setValidationData] = useState(null);
  const [testbedTargets, setTestbedTargets] = useState(FALLBACK_TESTBED_TARGETS);

  const syncWithBackend = useCallback(async () => {
    setRefreshing(true);
    try {
      const health = await api.health();
      setBackendOnline(true);
      setBackendHealth(health);

      const [scannersRes, scansRes, findingsRes, valRes, testbedRes] = await Promise.all([
        api.scanners(),
        api.scans(),
        api.findings(),
        api.validation(),
        api.testbed(),
      ]);

      setScanners(scannersRes.scanners || []);
      setScans(scansRes.scans || []);
      setRealFindings(findingsRes.findings || []);
      setValidationData(valRes || null);
      setTestbedTargets(testbedRes.targets || FALLBACK_TESTBED_TARGETS);

      if ((findingsRes.findings || []).length > 0) {
        setIsDemoMode(false);
      }
    } catch {
      setBackendOnline(false);
      setBackendHealth(null);
      setValidationData(null);
      setScanners(
        SCANNER_META.map((m) => ({
          ...m,
          available: false,
          executable: null,
          status_reason: 'Backend API offline. Start FastAPI server to inspect executables and run scans.',
        }))
      );
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    syncWithBackend();
  }, [syncWithBackend]);

  const activeFindings = useMemo(() => {
    if (isDemoMode) return INITIAL_DEMO_FINDINGS;
    return backendOnline ? realFindings : localImported;
  }, [isDemoMode, backendOnline, realFindings, localImported]);

  const counts = useMemo(() => {
    let ast = 0;
    let binary = 0;
    let tls = 0;
    let critical = 0;
    for (const f of activeFindings) {
      if (f.source === 'ast') ast += 1;
      if (f.source === 'binary') binary += 1;
      if (f.source === 'tls') tls += 1;
      if (f.severity === 'critical') critical += 1;
    }
    return { total: activeFindings.length, ast, binary, tls, critical };
  }, [activeFindings]);

  const getScannerMeta = (id) =>
    scanners.find((s) => s.id === id) ||
    SCANNER_META.find((s) => s.id === id) || {
      id,
      name: id.toUpperCase(),
      available: false,
      install_hint: '',
    };

  const handleImported = async (clientFindings, _sourceName, viaBackend, replaceExisting) => {
    setIsDemoMode(false);
    if (viaBackend) {
      await syncWithBackend();
    } else if (clientFindings) {
      setLocalImported((prev) => (replaceExisting ? clientFindings : [...prev, ...clientFindings]));
    }
  };

  const handleClearRealFindings = async () => {
    try {
      await api.clearFindings();
      await syncWithBackend();
      setLocalImported([]);
    } catch {
      // handled silently; refresh reflects actual state
    }
  };

  const pageHeader = PAGE_HEADERS[activePage];

  return (
    <div className="app-shell">
      <Topbar
        activePage={activePage}
        onSelectPage={setActivePage}
        counts={counts}
        scanners={scanners}
        searchQuery={searchQuery}
        onSearchChange={(value) => {
          setSearchQuery(value);
          if (activePage !== 'overview' && activePage !== 'findings' && value.trim()) {
            setActivePage('findings');
          }
        }}
        onRefresh={syncWithBackend}
        isDemoMode={isDemoMode}
        backendOnline={backendOnline}
        refreshing={refreshing}
      />

      <div className="main-area">
        <main className="content-body">
          {pageHeader && (
            <div className="page-header-band">
              <div>
                <div className="eyebrow accent">{pageHeader.eyebrow}</div>
                <h1>
                  {pageHeader.title} <span className="text-mint">{pageHeader.accent}</span>
                </h1>
                <p>{pageHeader.subtitle}</p>
              </div>
              <div className="toolbar">
                <span className="mode-pill">
                  {counts.total} ACTIVE FINDING{counts.total === 1 ? '' : 'S'}
                </span>
              </div>
            </div>
          )}

          {activePage === 'overview' && (
            <OverviewPage
              findings={activeFindings}
              scanners={scanners}
              scans={scans}
              isDemoMode={isDemoMode}
              backendOnline={backendOnline}
              searchQuery={searchQuery}
              onSearchChange={setSearchQuery}
              onInspect={setSelectedFinding}
              onNavigate={setActivePage}
            />
          )}

          {activePage === 'ast' && (
            <ScannerPage
              scannerId="ast"
              scannerMeta={getScannerMeta('ast')}
              findings={activeFindings.filter((f) => f.source === 'ast')}
              backendOnline={backendOnline}
              onInspect={setSelectedFinding}
              onScanCompleted={syncWithBackend}
            />
          )}

          {activePage === 'binary' && (
            <ScannerPage
              scannerId="binary"
              scannerMeta={getScannerMeta('binary')}
              findings={activeFindings.filter((f) => f.source === 'binary')}
              backendOnline={backendOnline}
              onInspect={setSelectedFinding}
              onScanCompleted={syncWithBackend}
            />
          )}

          {activePage === 'tls' && (
            <TlsPage
              scannerMeta={getScannerMeta('tls')}
              findings={activeFindings.filter((f) => f.source === 'tls')}
              backendOnline={backendOnline}
              onInspect={setSelectedFinding}
              onScanCompleted={syncWithBackend}
            />
          )}

          {activePage === 'findings' && (
            <UnifiedFindingsTable
              findings={activeFindings}
              onInspect={setSelectedFinding}
              searchQuery={searchQuery}
              onSearchChange={setSearchQuery}
            />
          )}

          {activePage === 'testbed' && (
            <TestbedPage
              targets={testbedTargets}
              findings={activeFindings}
              backendOnline={backendOnline}
              onRefresh={syncWithBackend}
            />
          )}

          {activePage === 'reports' && (
            <ReportsPage
              findings={activeFindings}
              validationData={isDemoMode ? null : backendOnline ? validationData : null}
              backendOnline={backendOnline}
              isDemoMode={isDemoMode}
            />
          )}

          {activePage === 'settings' && (
            <SettingsPage
              backendHealth={backendHealth}
              backendOnline={backendOnline}
              scanners={scanners}
              isDemoMode={isDemoMode}
              findingsCount={activeFindings.length}
              onImported={handleImported}
              onResetDemo={() => setIsDemoMode(true)}
              onClearRealFindings={handleClearRealFindings}
            />
          )}
        </main>
      </div>

      <footer className="ze-footer">
        <div className="ze-footer-inner">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span className="ze-wordmark" style={{ fontSize: '0.88rem' }}>
              CryptoB<span className="ze-ring" style={{ width: 11, height: 11, borderWidth: 2.4 }} />M-Guard
            </span>
            <span>· Member 4 Integration, Validation &amp; Cryptographic Intelligence</span>
          </div>
          <div className="mono" style={{ fontSize: '0.7rem' }}>
            {backendOnline ? 'API CONNECTED · FASTAPI v2.0.0' : 'STANDALONE MODE · CLIENT ENGINE ACTIVE'}
          </div>
        </div>
      </footer>

      <FindingDetailDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
      />
    </div>
  );
}
