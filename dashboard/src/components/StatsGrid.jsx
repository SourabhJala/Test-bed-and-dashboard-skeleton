import React from 'react';
import { Layers, ShieldAlert, Network, BadgeCheck } from 'lucide-react';

export default function StatsGrid({ findings, weakCount }) {
  const total = findings.length;
  const tlsCount = findings.filter((f) => f.source === 'tls').length;
  const highConfCount = findings.filter((f) => f.confidence === 'high').length;

  const astCount = findings.filter((f) => f.source === 'ast').length;
  const binCount = findings.filter((f) => f.source === 'binary').length;
  const weakPct = total > 0 ? Math.round((weakCount / total) * 100) : 0;
  const highPct = total > 0 ? Math.round((highConfCount / total) * 100) : 0;

  const cards = [
    {
      label: 'Total Findings',
      value: total,
      sub: `${astCount} AST · ${binCount} Binary · ${tlsCount} TLS`,
      icon: Layers,
      tone: 'accent',
    },
    {
      label: 'Weak Algorithms',
      value: weakCount,
      sub: `${weakPct}% flagged as deprecated or undersized`,
      icon: ShieldAlert,
      tone: 'danger',
    },
    {
      label: 'TLS Connections',
      value: tlsCount,
      sub: 'Passive handshake & cipher telemetry',
      icon: Network,
      tone: 'accent',
    },
    {
      label: 'High Confidence Findings',
      value: highConfCount,
      sub: `${highPct}% verified with deterministic evidence`,
      icon: BadgeCheck,
      tone: 'ok',
    },
  ];

  return (
    <section className="kpi-grid animate-in" aria-label="Key Statistics">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <article className="kpi-card" key={card.label}>
            <div className="kpi-header">
              <span className="kpi-label">{card.label}</span>
              <div className={`kpi-icon ${card.tone}`}>
                <Icon size={18} />
              </div>
            </div>
            <div className="kpi-value">{card.value}</div>
            <div className="kpi-sub">{card.sub}</div>
          </article>
        );
      })}
    </section>
  );
}
