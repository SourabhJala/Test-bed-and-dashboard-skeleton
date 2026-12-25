import React, { useMemo, useState } from 'react';
import { ArrowUpDown, Download, RotateCcw } from 'lucide-react';
import { findingsToCsv, triggerDownload } from '../utils/crypto';

const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, safe: 1 };
const CONF_RANK = { high: 3, medium: 2, low: 1 };

export default function UnifiedFindingsTable({
  findings,
  onInspect,
  title = 'Unified Findings',
  subtitle = 'Click any row to inspect full evidence, scanner metadata, and remediation.',
  showSourceFilter = true,
  searchQuery = '',
  onSearchChange,
  emptyMessage = 'No findings match the current filters.',
}) {
  const [sourceFilter, setSourceFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [confidenceFilter, setConfidenceFilter] = useState('all');
  const [algorithmFilter, setAlgorithmFilter] = useState('all');
  const [sortBy, setSortBy] = useState('severity');
  const [sortDir, setSortDir] = useState('desc');

  const algorithmOptions = useMemo(() => {
    const set = new Set(findings.map((f) => f.canonical_algorithm || f.algorithm).filter(Boolean));
    return Array.from(set).sort();
  }, [findings]);

  const sourceCounts = useMemo(() => {
    const c = { all: findings.length, ast: 0, binary: 0, tls: 0 };
    for (const f of findings) c[f.source] = (c[f.source] || 0) + 1;
    return c;
  }, [findings]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = findings.filter((f) => {
      if (showSourceFilter && sourceFilter !== 'all' && f.source !== sourceFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (confidenceFilter !== 'all' && f.confidence !== confidenceFilter) return false;
      if (algorithmFilter !== 'all' && (f.canonical_algorithm || f.algorithm) !== algorithmFilter) return false;
      if (!q) return true;
      return [
        f.id,
        f.source,
        f.algorithm,
        f.canonical_algorithm,
        f.location,
        f.service,
        f.severity,
        f.confidence,
        f.description,
        f.cipher_suite,
        f.tls_version,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    return [...list].sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'severity') cmp = (SEV_RANK[a.severity] || 0) - (SEV_RANK[b.severity] || 0);
      else if (sortBy === 'confidence') cmp = (CONF_RANK[a.confidence] || 0) - (CONF_RANK[b.confidence] || 0);
      else if (sortBy === 'key_size') cmp = (a.key_size || 0) - (b.key_size || 0);
      else cmp = String(a[sortBy] || '').localeCompare(String(b[sortBy] || ''));
      return sortDir === 'asc' ? cmp : -cmp;
    });
  }, [findings, showSourceFilter, sourceFilter, severityFilter, confidenceFilter, algorithmFilter, searchQuery, sortBy, sortDir]);

  const toggleSort = (field) => {
    if (sortBy === field) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else {
      setSortBy(field);
      setSortDir(field === 'severity' || field === 'confidence' ? 'desc' : 'asc');
    }
  };

  const resetFilters = () => {
    setSourceFilter('all');
    setSeverityFilter('all');
    setConfidenceFilter('all');
    setAlgorithmFilter('all');
    if (onSearchChange) onSearchChange('');
  };

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <span className="eyebrow accent">CATALOG</span>
          <h3 className="card-title" style={{ marginTop: 4 }}>{title}</h3>
          <p className="card-subtitle">
            {subtitle} Showing <span className="mono">{filtered.length}</span> of <span className="mono">{findings.length}</span>.
          </p>
        </div>
        <div className="toolbar">
          <button
            type="button"
            className="btn btn-sm"
            disabled={filtered.length === 0}
            onClick={() =>
              triggerDownload('cryptobom-findings.json', JSON.stringify(filtered, null, 2), 'application/json')
            }
          >
            <Download size={13} />
            <span>JSON</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={filtered.length === 0}
            onClick={() =>
              triggerDownload('cryptobom-findings.csv', findingsToCsv(filtered), 'text/csv;charset=utf-8')
            }
          >
            <Download size={13} />
            <span>CSV</span>
          </button>
        </div>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginBottom: 14 }}>
        {showSourceFilter ? (
          <div className="chip-row" role="group" aria-label="Filter by scanner">
            {[
              { id: 'all', label: 'All' },
              { id: 'ast', label: 'AST' },
              { id: 'binary', label: 'Binary' },
              { id: 'tls', label: 'TLS' },
            ].map((chip) => (
              <button
                key={chip.id}
                type="button"
                className={`filter-chip ${sourceFilter === chip.id ? 'active' : ''}`}
                onClick={() => setSourceFilter(chip.id)}
              >
                <span>{chip.label}</span>
                <span style={{ opacity: 0.72 }}>{sourceCounts[chip.id] || 0}</span>
              </button>
            ))}
          </div>
        ) : <div />}

        <div className="toolbar">
          <select className="select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} aria-label="Filter by severity">
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="safe">Safe</option>
          </select>
          <select className="select" value={confidenceFilter} onChange={(e) => setConfidenceFilter(e.target.value)} aria-label="Filter by confidence">
            <option value="all">All Confidence</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select className="select" value={algorithmFilter} onChange={(e) => setAlgorithmFilter(e.target.value)} aria-label="Filter by algorithm">
            <option value="all">All Algorithms</option>
            {algorithmOptions.map((alg) => (
              <option key={alg} value={alg}>{alg}</option>
            ))}
          </select>
          <button type="button" className="btn btn-sm" onClick={resetFilters}>
            <RotateCcw size={13} />
            <span>Reset</span>
          </button>
        </div>
      </div>

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th className="sortable" onClick={() => toggleSort('source')}>
                Scanner <ArrowUpDown size={11} style={{ verticalAlign: 'middle' }} />
              </th>
              <th className="sortable" onClick={() => toggleSort('algorithm')}>
                Algorithm <ArrowUpDown size={11} style={{ verticalAlign: 'middle' }} />
              </th>
              <th className="sortable" onClick={() => toggleSort('key_size')}>
                Key Size <ArrowUpDown size={11} style={{ verticalAlign: 'middle' }} />
              </th>
              <th className="sortable" onClick={() => toggleSort('severity')}>
                Severity <ArrowUpDown size={11} style={{ verticalAlign: 'middle' }} />
              </th>
              <th className="sortable" onClick={() => toggleSort('confidence')}>
                Confidence <ArrowUpDown size={11} style={{ verticalAlign: 'middle' }} />
              </th>
              <th className="sortable" onClick={() => toggleSort('location')}>
                Location <ArrowUpDown size={11} style={{ verticalAlign: 'middle' }} />
              </th>
              <th>Service</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="empty-state">{emptyMessage}</td>
              </tr>
            ) : (
              filtered.map((f) => (
                <tr key={f.id} className="clickable" onClick={() => onInspect(f)}>
                  <td>
                    <span className={`badge badge-${f.source}`}>{f.source}</span>
                  </td>
                  <td>
                    <strong className="mono">{f.algorithm}</strong>
                  </td>
                  <td className="mono">{f.key_size !== null && f.key_size !== undefined ? `${f.key_size}b` : '—'}</td>
                  <td>
                    <span className={`badge badge-${f.severity || 'medium'}`}>{f.severity || 'medium'}</span>
                  </td>
                  <td style={{ textTransform: 'capitalize' }}>{f.confidence}</td>
                  <td className="mono text-sm">{f.location}</td>
                  <td>{f.service || <span className="muted">—</span>}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
