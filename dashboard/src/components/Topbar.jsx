import React from 'react';
import { Menu, RefreshCw, Search } from 'lucide-react';

const PAGE_META = {
  overview: {
    title: 'Overview',
    subtitle: 'Cryptographic posture, scanner status, and asset distribution',
  },
  ast: {
    title: 'AST Scanner',
    subtitle: 'Member 1 · Static source-code cryptographic analysis (Rust / Tree-sitter)',
  },
  binary: {
    title: 'Binary Scanner',
    subtitle: 'Member 2 · ELF symbol & byte-pattern inspection (Rust / goblin)',
  },
  tls: {
    title: 'TLS Intelligence',
    subtitle: 'Member 3 · Handshake protocol, cipher suite, and KEX analysis (Go / gopacket)',
  },
  findings: {
    title: 'Unified Findings',
    subtitle: 'Normalized inventory across AST, Binary, and TLS scanners',
  },
  testbed: {
    title: 'Testbed',
    subtitle: 'Controlled vulnerable targets and expected ground-truth comparison',
  },
  reports: {
    title: 'Reports & Validation',
    subtitle: 'Ground-truth benchmarking against answers.json and exports',
  },
  settings: {
    title: 'Settings',
    subtitle: 'Scanner integrations, JSON/CBOM import, and backend status',
  },
};

export default function Topbar({
  activePage,
  searchQuery,
  onSearchChange,
  onOpenMobileMenu,
  onRefresh,
  isDemoMode,
  backendOnline,
  refreshing,
}) {
  const meta = PAGE_META[activePage] || PAGE_META.overview;

  return (
    <header className="topbar">
      <div className="topbar-left">
        <button
          type="button"
          className="mobile-menu-btn"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
        >
          <Menu size={18} />
        </button>
        <div className="topbar-title-group">
          <h2>{meta.title}</h2>
          <span>{meta.subtitle}</span>
        </div>
      </div>

      <div className="topbar-right">
        <div className="topbar-search">
          <Search size={14} className="topbar-search-icon" />
          <input
            type="search"
            placeholder="Search algorithm, path, service..."
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            aria-label="Search cryptographic findings"
          />
        </div>

        <span className={`mode-pill ${isDemoMode ? 'demo' : 'live'}`}>
          {isDemoMode ? 'DEMO DATA' : backendOnline ? 'LIVE / IMPORTED' : 'IMPORTED'}
        </span>

        <button
          type="button"
          className="btn btn-sm"
          onClick={onRefresh}
          disabled={refreshing}
          title="Refresh backend status and findings"
        >
          <RefreshCw size={14} />
          <span>{refreshing ? 'Syncing' : 'Refresh'}</span>
        </button>
      </div>
    </header>
  );
}
