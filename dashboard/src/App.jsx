import React, { useCallback, useEffect, useMemo, useState } from 'react';
import Sidebar from './components/Sidebar';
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

export default function App() {
  const [activePage, setActivePage] = useState('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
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

  return (
    <div className="app-shell">
      <Sidebar
        activePage={activePage}
        onSelectPage={setActivePage}
        counts={counts}
        backendOnline={backendOnline}
        isDemoMode={isDemoMode}
        isOpen={mobileMenuOpen}
        onClose={() => setMobileMenuOpen(false)}
      />

      <div className="main-area">
        <Topbar
          activePage={activePage}
          searchQuery={searchQuery}
          onSearchChange={(value) => {
            setSearchQuery(value);
            if (activePage !== 'overview' && activePage !== 'findings' && value.trim()) {
              setActivePage('findings');
            }
          }}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onRefresh={syncWithBackend}
          isDemoMode={isDemoMode}
          backendOnline={backendOnline}
          refreshing={refreshing}
        />

        <main className="content-body">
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

      <FindingDetailDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
      />
    </div>
  );
}
