import React from 'react';
import {
  LayoutDashboard,
  FileCode2,
  Cpu,
  GlobeLock,
  ShieldAlert,
  FlaskConical,
  FileBarChart2,
  Settings,
  ShieldCheck,
} from 'lucide-react';

export const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, section: 'Intelligence' },
  { id: 'ast', label: 'AST Scanner', icon: FileCode2, section: 'Scanners' },
  { id: 'binary', label: 'Binary Scanner', icon: Cpu, section: 'Scanners' },
  { id: 'tls', label: 'TLS Intelligence', icon: GlobeLock, section: 'Scanners' },
  { id: 'findings', label: 'Unified Findings', icon: ShieldAlert, section: 'Analysis' },
  { id: 'testbed', label: 'Testbed', icon: FlaskConical, section: 'Analysis' },
  { id: 'reports', label: 'Reports', icon: FileBarChart2, section: 'Analysis' },
  { id: 'settings', label: 'Settings', icon: Settings, section: 'System' },
];

export default function Sidebar({
  activePage,
  onSelectPage,
  counts,
  backendOnline,
  isDemoMode,
  isOpen,
  onClose,
}) {
  const sections = ['Intelligence', 'Scanners', 'Analysis', 'System'];

  return (
    <>
      <div
        className={`sidebar-backdrop ${isOpen ? 'open' : ''}`}
        onClick={onClose}
        aria-hidden="true"
      />
      <aside className={`sidebar ${isOpen ? 'open' : ''}`} aria-label="Primary Sidebar">
        <div>
          <div className="sidebar-brand">
            <div className="brand-mark" aria-hidden="true">
              <ShieldCheck size={19} strokeWidth={2.2} />
            </div>
            <div className="brand-text">
              <h1>CryptoBOM-Guard</h1>
              <span>Member 4 · Intel Console</span>
            </div>
          </div>

          {sections.map((section) => (
            <div key={section}>
              <div className="sidebar-section-label">{section}</div>
              <nav className="nav-list">
                {NAV_ITEMS.filter((i) => i.section === section).map((item) => {
                  const Icon = item.icon;
                  const active = activePage === item.id;
                  let badge = null;
                  let badgeClass = 'nav-badge';
                  if (item.id === 'findings' && counts.total > 0) badge = counts.total;
                  if (item.id === 'findings' && counts.critical > 0) badgeClass = 'nav-badge danger';
                  if (item.id === 'ast' && counts.ast > 0) badge = counts.ast;
                  if (item.id === 'binary' && counts.binary > 0) badge = counts.binary;
                  if (item.id === 'tls' && counts.tls > 0) badge = counts.tls;

                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={`nav-item ${active ? 'active' : ''}`}
                      onClick={() => {
                        onSelectPage(item.id);
                        onClose();
                      }}
                    >
                      <span className="nav-item-left">
                        <Icon size={16} strokeWidth={1.9} />
                        <span>{item.label}</span>
                      </span>
                      {badge !== null && <span className={badgeClass}>{badge}</span>}
                    </button>
                  );
                })}
              </nav>
            </div>
          ))}
        </div>

        <div className="sidebar-footer">
          <div className="status-row">
            <span className={`status-dot ${backendOnline ? 'online' : 'offline'}`} />
            <span>{backendOnline ? 'API Connected' : 'Standalone Mode'}</span>
          </div>
          <div>
            {isDemoMode
              ? 'Viewing labeled DEMO DATA'
              : 'Viewing live/imported findings'}
          </div>
        </div>
      </aside>
    </>
  );
}
