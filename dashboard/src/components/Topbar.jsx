import React, { useEffect, useRef, useState } from 'react';
import {
  ChevronDown,
  Cpu,
  FileBarChart2,
  FileCode2,
  FlaskConical,
  GlobeLock,
  LayoutDashboard,
  Menu,
  RefreshCw,
  Search,
  Settings,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';

const SCANNER_ITEMS = [
  { id: 'ast', label: 'AST Scanner', sub: 'Member 1 · Rust / Tree-sitter', icon: FileCode2 },
  { id: 'binary', label: 'Binary Scanner', sub: 'Member 2 · Rust / goblin', icon: Cpu },
  { id: 'tls', label: 'TLS Intelligence', sub: 'Member 3 · Go / gopacket', icon: GlobeLock },
];

export default function Topbar({
  activePage,
  onSelectPage,
  counts,
  scanners,
  searchQuery,
  onSearchChange,
  onRefresh,
  isDemoMode,
  backendOnline,
  refreshing,
}) {
  const [scannersOpen, setScannersOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const dropdownRef = useRef(null);

  useEffect(() => {
    const handleClickOutside = (e) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target)) {
        setScannersOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const isScannerActive = ['ast', 'binary', 'tls'].includes(activePage);
  const scannerById = (id) => scanners.find((s) => s.id === id);

  const navigate = (page) => {
    onSelectPage(page);
    setScannersOpen(false);
    setMobileOpen(false);
  };

  return (
    <>
      <header className="ze-topbar">
        <div className="ze-topbar-inner">
          {/* Brand Wordmark (ZeBeyond ring motif) */}
          <button
            type="button"
            className="ze-brand"
            onClick={() => navigate('overview')}
            aria-label="CryptoBOM-Guard Home"
          >
            <span className="ze-wordmark">
              CryptoB<span className="ze-ring" aria-hidden="true" />M-Guard
            </span>
            <span className="ze-brand-tag">M4</span>
          </button>

          {/* Center Navigation */}
          <nav className="ze-nav" aria-label="Primary Navigation">
            <button
              type="button"
              className={`ze-nav-btn ${activePage === 'overview' ? 'active' : ''}`}
              onClick={() => navigate('overview')}
            >
              <LayoutDashboard size={15} />
              <span>Overview</span>
            </button>

            <div className="ze-dropdown-wrap" ref={dropdownRef}>
              <button
                type="button"
                className={`ze-nav-btn ${isScannerActive ? 'active' : ''}`}
                onClick={() => setScannersOpen((o) => !o)}
                aria-expanded={scannersOpen}
                aria-haspopup="menu"
              >
                <Cpu size={15} />
                <span>Scanners</span>
                <ChevronDown size={14} style={{ opacity: 0.75 }} />
              </button>

              {scannersOpen && (
                <div className="ze-dropdown-menu" role="menu">
                  {SCANNER_ITEMS.map((item) => {
                    const Icon = item.icon;
                    const meta = scannerById(item.id);
                    const count = counts[item.id] || 0;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        role="menuitem"
                        className={`ze-dropdown-item ${activePage === item.id ? 'active' : ''}`}
                        onClick={() => navigate(item.id)}
                      >
                        <span className="ze-dropdown-item-main">
                          <Icon size={16} color="var(--accent)" />
                          <span>
                            <span style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600 }}>
                              {item.label}
                            </span>
                            <span className="ze-dropdown-sub">{item.sub}</span>
                          </span>
                        </span>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                          {count > 0 && <span className="ze-nav-count">{count}</span>}
                          <span
                            className={`status-dot ${meta?.available ? 'online' : 'offline'}`}
                            title={meta?.available ? 'Ready' : 'Unavailable'}
                          />
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <button
              type="button"
              className={`ze-nav-btn ${activePage === 'findings' ? 'active' : ''}`}
              onClick={() => navigate('findings')}
            >
              <ShieldAlert size={15} />
              <span>Findings</span>
              {counts.total > 0 && (
                <span className={`ze-nav-count ${counts.critical > 0 ? 'danger' : ''}`}>
                  {counts.total}
                </span>
              )}
            </button>

            <button
              type="button"
              className={`ze-nav-btn ${activePage === 'testbed' ? 'active' : ''}`}
              onClick={() => navigate('testbed')}
            >
              <FlaskConical size={15} />
              <span>Testbed</span>
            </button>

            <button
              type="button"
              className={`ze-nav-btn ${activePage === 'reports' ? 'active' : ''}`}
              onClick={() => navigate('reports')}
            >
              <FileBarChart2 size={15} />
              <span>Reports</span>
            </button>
          </nav>

          {/* Right Utility Controls + Primary CTA */}
          <div className="ze-topbar-right">
            <div className="ze-search-wrap">
              <Search size={14} className="ze-search-icon" />
              <input
                type="search"
                className="ze-search-input"
                placeholder="Search algorithms, paths..."
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                aria-label="Search cryptographic findings"
              />
            </div>

            <span
              className={`mode-pill ${isDemoMode ? 'demo' : 'live'}`}
              title={backendOnline ? 'FastAPI backend connected' : 'Running in standalone mode'}
            >
              <span className={`status-dot ${backendOnline ? 'online' : 'offline'}`} />
              {isDemoMode ? 'DEMO' : backendOnline ? 'LIVE' : 'LOCAL'}
            </span>

            <button
              type="button"
              className="ze-icon-btn"
              onClick={onRefresh}
              disabled={refreshing}
              title="Sync with FastAPI backend"
              aria-label="Refresh backend status"
            >
              <RefreshCw size={15} style={refreshing ? { animation: 'spin 1s linear infinite' } : undefined} />
            </button>

            <button
              type="button"
              className="ze-icon-btn"
              onClick={() => navigate('settings')}
              title="Settings & Scanner Integrations"
              aria-label="Open Settings"
              style={
                activePage === 'settings'
                  ? { borderColor: 'var(--border-accent)', color: 'var(--accent)', background: 'var(--accent-soft)' }
                  : undefined
              }
            >
              <Settings size={15} />
            </button>

            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => navigate('settings')}
            >
              <Upload size={13} />
              <span>Import JSON</span>
            </button>

            <button
              type="button"
              className="ze-icon-btn mobile-menu-btn"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={17} />
            </button>
          </div>
        </div>
      </header>

      {/* Mobile Drawer */}
      <div
        className={`mobile-drawer-overlay ${mobileOpen ? 'open' : ''}`}
        onClick={() => setMobileOpen(false)}
      >
        <div className="mobile-drawer" onClick={(e) => e.stopPropagation()}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
            <span className="ze-wordmark">
              CryptoB<span className="ze-ring" aria-hidden="true" />M-Guard
            </span>
            <button
              type="button"
              className="ze-icon-btn"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation menu"
            >
              <X size={16} />
            </button>
          </div>

          <input
            type="search"
            className="input"
            placeholder="Search findings..."
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            style={{ width: '100%', marginBottom: 8 }}
          />

          {[
            { id: 'overview', label: 'Overview', icon: LayoutDashboard },
            ...SCANNER_ITEMS,
            { id: 'findings', label: 'Unified Findings', icon: ShieldAlert },
            { id: 'testbed', label: 'Testbed', icon: FlaskConical },
            { id: 'reports', label: 'Reports & Validation', icon: FileBarChart2 },
            { id: 'settings', label: 'Settings & Import', icon: Settings },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`ze-nav-btn ${activePage === item.id ? 'active' : ''}`}
                style={{ width: '100%', justifyContent: 'flex-start' }}
                onClick={() => navigate(item.id)}
              >
                <Icon size={16} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>
    </>
  );
}
