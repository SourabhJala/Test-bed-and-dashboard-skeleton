import React, { useMemo, useState } from 'react';
import Sidebar from './components/Sidebar';
import Topbar from './components/Topbar';
import HeroSection from './components/HeroSection';
import StatsGrid from './components/StatsGrid';
import AnalyticsCharts from './components/AnalyticsCharts';
import FindingsTable from './components/FindingsTable';
import RecentActivity from './components/RecentActivity';
import FindingDetailDrawer from './components/FindingDetailDrawer';
import AlgorithmAnalysisPage from './pages/AlgorithmAnalysisPage';
import TestbedPage from './pages/TestbedPage';
import DocumentationPage from './pages/DocumentationPage';
import SettingsPage from './pages/SettingsPage';
import {
  RECENT_ACTIVITY,
  SAMPLE_FINDINGS,
  extractTlsInfo,
  isWeakFinding,
} from './data/sampleFindings';

export default function App() {
  const [activePage, setActivePage] = useState('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [findings, setFindings] = useState(SAMPLE_FINDINGS);
  const [isSampleMode, setIsSampleMode] = useState(true);
  const [dataSourceLabel, setDataSourceLabel] = useState('Sample Telemetry · Ready for Integration');
  const [lastUpdated, setLastUpdated] = useState('Sample Snapshot (Static UI)');

  const [searchQuery, setSearchQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [confidenceFilter, setConfidenceFilter] = useState('all');
  const [weakOnly, setWeakOnly] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState(null);

  const weakCount = useMemo(
    () => findings.filter(isWeakFinding).length,
    [findings]
  );

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();

    return findings.filter((item) => {
      if (sourceFilter !== 'all' && item.source !== sourceFilter) return false;
      if (confidenceFilter !== 'all' && item.confidence !== confidenceFilter) return false;
      if (weakOnly && !isWeakFinding(item)) return false;

      if (!q) return true;

      const { tlsVersion, cipherSuite } = extractTlsInfo(item);
      const searchable = [
        item.algorithm,
        item.source,
        item.location,
        item.service,
        item.confidence,
        item.key_size !== null ? String(item.key_size) : '',
        tlsVersion,
        cipherSuite,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      return searchable.includes(q);
    });
  }, [findings, searchQuery, sourceFilter, confidenceFilter, weakOnly]);

  const handleResetFilters = () => {
    setSearchQuery('');
    setSourceFilter('all');
    setConfidenceFilter('all');
    setWeakOnly(false);
  };

  const handleImportFindings = (imported, sourceName) => {
    setFindings(imported);
    setIsSampleMode(false);
    setDataSourceLabel(`Loaded: ${sourceName}`);
    setLastUpdated(new Date().toLocaleTimeString());
    handleResetFilters();
  };

  const handleResetSample = () => {
    setFindings(SAMPLE_FINDINGS);
    setIsSampleMode(true);
    setDataSourceLabel('Sample Telemetry · Ready for Integration');
    setLastUpdated('Sample Snapshot (Static UI)');
    handleResetFilters();
  };

  return (
    <div className="app-shell">
      <Sidebar
        activePage={activePage}
        onSelectPage={setActivePage}
        totalFindings={findings.length}
        weakFindings={weakCount}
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
          alerts={RECENT_ACTIVITY.slice(0, 3)}
        />

        <main className="content-body">
          {activePage === 'overview' && (
            <>
              <HeroSection
                dataSourceLabel={dataSourceLabel}
                isSampleMode={isSampleMode}
                lastUpdated={lastUpdated}
              />
              <StatsGrid findings={filteredFindings} weakCount={filteredFindings.filter(isWeakFinding).length} />
              <AnalyticsCharts findings={filteredFindings} />
              <FindingsTable
                findings={filteredFindings}
                sourceFilter={sourceFilter}
                onSourceFilterChange={setSourceFilter}
                confidenceFilter={confidenceFilter}
                onConfidenceFilterChange={setConfidenceFilter}
                weakOnly={weakOnly}
                onWeakOnlyToggle={() => setWeakOnly((prev) => !prev)}
                onResetFilters={handleResetFilters}
                onInspectFinding={setSelectedFinding}
              />
              <RecentActivity events={RECENT_ACTIVITY} />
            </>
          )}

          {activePage === 'findings' && (
            <FindingsTable
              findings={filteredFindings}
              sourceFilter={sourceFilter}
              onSourceFilterChange={setSourceFilter}
              confidenceFilter={confidenceFilter}
              onConfidenceFilterChange={setConfidenceFilter}
              weakOnly={weakOnly}
              onWeakOnlyToggle={() => setWeakOnly((prev) => !prev)}
              onResetFilters={handleResetFilters}
              onInspectFinding={setSelectedFinding}
            />
          )}

          {activePage === 'analysis' && (
            <AlgorithmAnalysisPage
              findings={filteredFindings}
              onInspectFinding={setSelectedFinding}
            />
          )}

          {activePage === 'testbed' && <TestbedPage />}

          {activePage === 'docs' && <DocumentationPage />}

          {activePage === 'settings' && (
            <SettingsPage
              isSampleMode={isSampleMode}
              findingsCount={findings.length}
              onImportFindings={handleImportFindings}
              onResetSample={handleResetSample}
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
