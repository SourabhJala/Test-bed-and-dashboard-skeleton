import React from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import { normalizeAlgorithmFamily } from '../data/sampleFindings';

const SOURCE_COLORS = {
  AST: '#6d28d9',
  Binary: '#2563eb',
  TLS: '#f05a28',
};

const CONFIDENCE_COLORS = {
  High: '#1b7a52',
  Medium: '#d97706',
  Low: '#787882',
};

const TOOLTIP_STYLE = {
  backgroundColor: '#17171a',
  border: 'none',
  borderRadius: '10px',
  color: '#faf8f5',
  fontSize: '0.8rem',
  padding: '8px 12px',
};

export default function AnalyticsCharts({ findings }) {
  const sourceData = [
    { name: 'AST', count: findings.filter((f) => f.source === 'ast').length },
    { name: 'Binary', count: findings.filter((f) => f.source === 'binary').length },
    { name: 'TLS', count: findings.filter((f) => f.source === 'tls').length },
  ];

  const algoCounts = findings.reduce((acc, item) => {
    const family = normalizeAlgorithmFamily(item);
    acc[family] = (acc[family] || 0) + 1;
    return acc;
  }, {});

  const algoData = Object.entries(algoCounts)
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count);

  const confidenceData = [
    { name: 'High', value: findings.filter((f) => f.confidence === 'high').length },
    { name: 'Medium', value: findings.filter((f) => f.confidence === 'medium').length },
    { name: 'Low', value: findings.filter((f) => f.confidence === 'low').length },
  ].filter((d) => d.value > 0);

  return (
    <section className="charts-grid animate-in" aria-label="Visual Analytics">
      <article className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Findings by Source</h3>
            <p className="card-subtitle">AST scanner, ELF binary, and TLS sniffer</p>
          </div>
        </div>
        <div className="chart-box">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={sourceData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#ece6dc" vertical={false} />
              <XAxis dataKey="name" tick={{ fill: '#4a4a52', fontSize: 12 }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: '#787882', fontSize: 12 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: 'rgba(240, 90, 40, 0.06)' }} />
              <Bar dataKey="count" radius={[8, 8, 0, 0]} maxBarSize={48}>
                {sourceData.map((entry) => (
                  <Cell key={entry.name} fill={SOURCE_COLORS[entry.name]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </article>

      <article className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Algorithm Distribution</h3>
            <p className="card-subtitle">Detected cryptographic primitive families</p>
          </div>
        </div>
        <div className="chart-box">
          {algoData.length === 0 ? (
            <div className="empty-state" style={{ padding: '56px 12px' }}>
              <p style={{ margin: 0 }}>No matching algorithms in current filter.</p>
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={algoData}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 6, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#ece6dc" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: '#787882', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="name" width={58} tick={{ fill: '#17171a', fontSize: 12, fontWeight: 600 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: 'rgba(240, 90, 40, 0.06)' }} />
                <Bar dataKey="count" fill="#f05a28" radius={[0, 8, 8, 0]} maxBarSize={22} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </article>

      <article className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Confidence Distribution</h3>
            <p className="card-subtitle">Detection certainty across all observations</p>
          </div>
        </div>
        <div className="chart-box" style={{ height: 186 }}>
          {confidenceData.length === 0 ? (
            <div className="empty-state" style={{ padding: '48px 12px' }}>
              <p style={{ margin: 0 }}>No confidence data for current filter.</p>
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={confidenceData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={74}
                  paddingAngle={3}
                >
                  {confidenceData.map((entry) => (
                    <Cell key={entry.name} fill={CONFIDENCE_COLORS[entry.name]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>
        <div className="confidence-legend">
          {['High', 'Medium', 'Low'].map((level) => {
            const count = findings.filter((f) => f.confidence === level.toLowerCase()).length;
            return (
              <span className="legend-item" key={level}>
                <span
                  className="legend-swatch"
                  style={{ backgroundColor: CONFIDENCE_COLORS[level] }}
                />
                <span>
                  {level}: {count}
                </span>
              </span>
            );
          })}
        </div>
      </article>
    </section>
  );
}
