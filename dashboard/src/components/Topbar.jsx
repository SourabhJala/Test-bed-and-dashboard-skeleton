import React, { useState } from 'react';
import { Bell, Menu, Search, X } from 'lucide-react';

const PAGE_META = {
  overview: {
    title: 'Overview',
    subtitle: 'Unified cryptographic posture & sample telemetry',
  },
  findings: {
    title: 'Cryptographic Findings',
    subtitle: 'Searchable inventory across AST, Binary, and TLS sources',
  },
  analysis: {
    title: 'Algorithm Analysis',
    subtitle: 'Cipher strength breakdown, key sizes, and risk posture',
  },
  testbed: {
    title: 'Testbed',
    subtitle: 'Intentionally weak local test targets & ground truth',
  },
  docs: {
    title: 'Documentation',
    subtitle: 'Common JSON schema & Member 3 Go sniffer workflow',
  },
  settings: {
    title: 'Settings',
    subtitle: 'Import CBOM JSON files, reset sample data & preferences',
  },
};

export default function Topbar({
  activePage,
  searchQuery,
  onSearchChange,
  onOpenMobileMenu,
  alerts,
}) {
  const [notifOpen, setNotifOpen] = useState(false);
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
          <Menu size={19} />
        </button>
        <div className="topbar-title-group">
          <h2>{meta.title}</h2>
          <span>{meta.subtitle}</span>
        </div>
      </div>

      <div className="topbar-right">
        <div className="topbar-search">
          <Search size={15} className="topbar-search-icon" />
          <input
            type="search"
            placeholder="Search algorithm, file, service..."
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            aria-label="Search cryptographic findings"
          />
        </div>

        <div className="notif-wrapper">
          <button
            type="button"
            className="icon-btn"
            onClick={() => setNotifOpen((prev) => !prev)}
            aria-label="Toggle notifications"
          >
            <Bell size={17} />
            {alerts.length > 0 && <span className="notif-dot" />}
          </button>

          {notifOpen && (
            <div className="notif-popover" role="dialog" aria-label="Notifications">
              <h4>
                <span>Sample Security Alerts ({alerts.length})</span>
                <button
                  type="button"
                  onClick={() => setNotifOpen(false)}
                  style={{
                    border: 'none',
                    background: 'transparent',
                    cursor: 'pointer',
                    color: 'var(--text-muted)',
                  }}
                  aria-label="Close notifications"
                >
                  <X size={15} />
                </button>
              </h4>
              {alerts.map((alert) => (
                <div className="notif-item" key={alert.id}>
                  <strong>{alert.title}</strong>
                  <span>{alert.detail}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="profile-pill">
          <div className="profile-avatar">M4</div>
          <div className="profile-meta">
            <strong>Member 4</strong>
            <span>Testbed &amp; UI</span>
          </div>
        </div>
      </div>
    </header>
  );
}
