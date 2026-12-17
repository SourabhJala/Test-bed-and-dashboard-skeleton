import React from 'react';
import {
  LayoutDashboard,
  ShieldAlert,
  BarChart3,
  FlaskConical,
  BookOpen,
  Settings,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';

export const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'findings', label: 'Cryptographic Findings', icon: ShieldAlert },
  { id: 'analysis', label: 'Algorithm Analysis', icon: BarChart3 },
  { id: 'testbed', label: 'Testbed', icon: FlaskConical },
  { id: 'docs', label: 'Documentation', icon: BookOpen },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function Sidebar({
  activePage,
  onSelectPage,
  totalFindings,
  weakFindings,
  isOpen,
  onClose,
}) {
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
              <ShieldCheck size={20} strokeWidth={2.2} />
            </div>
            <div className="brand-text">
              <h1>CryptoBOM Guard</h1>
              <span>Member 4 · CBOM Console</span>
            </div>
          </div>

          <div className="sidebar-section-label">Intelligence</div>
          <nav className="nav-list">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activePage === item.id;
              let badge = null;
              if (item.id === 'findings') badge = totalFindings;
              if (item.id === 'analysis' && weakFindings > 0) badge = `${weakFindings} weak`;

              return (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-item ${isActive ? 'active' : ''}`}
                  onClick={() => {
                    onSelectPage(item.id);
                    onClose();
                  }}
                >
                  <span className="nav-item-left">
                    <Icon size={17} strokeWidth={2} />
                    <span>{item.label}</span>
                  </span>
                  {badge !== null && <span className="nav-badge">{badge}</span>}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <div className="sidebar-footer-tag">
            <Sparkles size={13} />
            <span>Schema v1 · Independent</span>
          </div>
          <p>
            Compatible with Member 1 (AST), Member 2 (ELF Binary), and Member 3 (Go TLS Sniffer)
            JSON output.
          </p>
        </div>
      </aside>
    </>
  );
}
