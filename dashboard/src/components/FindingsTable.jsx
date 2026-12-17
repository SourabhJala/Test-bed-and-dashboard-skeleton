import React from 'react';
import {
  AlertTriangle,
  Download,
  Eye,
  FilterX,
  SearchX,
} from 'lucide-react';
import { extractTlsInfo, isWeakFinding } from '../data/sampleFindings';

export default function FindingsTable({
  findings,
  sourceFilter,
  onSourceFilterChange,
  confidenceFilter,
  onConfidenceFilterChange,
  weakOnly,
  onWeakOnlyToggle,
  onResetFilters,
  onInspectFinding,
}) {
  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(findings, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'cryptobom_findings_export.json';
    link.click();
    URL.revokeObjectURL(url);
  };

  const hasActiveFilters =
    sourceFilter !== 'all' || confidenceFilter !== 'all' || weakOnly;

  return (
    <section className="card animate-in" aria-label="Cryptographic Findings Table">
      <div className="card-header">
        <div>
          <h3 className="card-title">Findings Inventory</h3>
          <p className="card-subtitle">
            Showing {findings.length} finding{findings.length === 1 ? '' : 's'} conforming to the
            team JSON schema
          </p>
        </div>
        <button type="button" className="btn-secondary" onClick={handleExportJson}>
          <Download size={15} />
          <span>Export JSON</span>
        </button>
      </div>

      <div className="toolbar">
        <div className="filter-group">
          <select
            className="filter-select"
            value={sourceFilter}
            onChange={(e) => onSourceFilterChange(e.target.value)}
            aria-label="Filter by source"
          >
            <option value="all">All Sources</option>
            <option value="ast">Source: AST</option>
            <option value="binary">Source: Binary</option>
            <option value="tls">Source: TLS</option>
          </select>

          <select
            className="filter-select"
            value={confidenceFilter}
            onChange={(e) => onConfidenceFilterChange(e.target.value)}
            aria-label="Filter by confidence"
          >
            <option value="all">All Confidence</option>
            <option value="high">Confidence: High</option>
            <option value="medium">Confidence: Medium</option>
            <option value="low">Confidence: Low</option>
          </select>

          <button
            type="button"
            className={`pill-toggle ${weakOnly ? 'active' : ''}`}
            onClick={onWeakOnlyToggle}
          >
            <AlertTriangle size={14} />
            <span>Weak Algorithms Only</span>
          </button>
        </div>

        {hasActiveFilters && (
          <button type="button" className="btn-secondary" onClick={onResetFilters}>
            <FilterX size={15} />
            <span>Reset Filters</span>
          </button>
        )}
      </div>

      {findings.length === 0 ? (
        <div className="empty-state">
          <div className="empty-state-icon">
            <SearchX size={22} />
          </div>
          <h4>No cryptographic findings match your filters</h4>
          <p>
            Try clearing the search query or resetting the source, confidence, and weak-algorithm
            filters.
          </p>
          <button type="button" className="btn-primary" onClick={onResetFilters}>
            Show All Findings
          </button>
        </div>
      ) : (
        <div className="table-scroll">
          <table className="findings-table">
            <thead>
              <tr>
                <th>Algorithm</th>
                <th>Source</th>
                <th>Key Size</th>
                <th>Location</th>
                <th>Service</th>
                <th>Confidence</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((finding, index) => {
                const weak = isWeakFinding(finding);
                const { tlsVersion, cipherSuite } = extractTlsInfo(finding);

                return (
                  <tr key={`${finding.source}-${finding.location}-${finding.algorithm}-${index}`}>
                    <td>
                      <div className="algo-cell">
                        <span className="algo-name">{finding.algorithm}</span>
                        {weak && (
                          <span className="weak-tag">
                            <AlertTriangle size={11} />
                            Weak / Deprecated
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      <span className={`badge badge-source-${finding.source}`}>
                        {finding.source}
                      </span>
                    </td>
                    <td className="mono-text">
                      {finding.key_size !== null ? `${finding.key_size}-bit` : '—'}
                    </td>
                    <td className="mono-text">{finding.location}</td>
                    <td>
                      {finding.service ? (
                        <span style={{ fontWeight: 600 }}>{finding.service}</span>
                      ) : (
                        <span className="mono-text">null</span>
                      )}
                    </td>
                    <td>
                      <span className={`badge badge-conf-${finding.confidence}`}>
                        {finding.confidence}
                      </span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
                        {tlsVersion || cipherSuite ? (
                          <div className="tls-meta-stack">
                            {tlsVersion && <strong>{tlsVersion}</strong>}
                            {cipherSuite && (
                              <span className="mono-text" style={{ fontSize: '0.72rem' }}>
                                {cipherSuite}
                              </span>
                            )}
                          </div>
                        ) : (
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }}>
                            Static / ELF target
                          </span>
                        )}
                        <button
                          type="button"
                          className="inspect-btn"
                          onClick={() => onInspectFinding(finding)}
                        >
                          <Eye size={13} />
                          <span>Inspect</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
