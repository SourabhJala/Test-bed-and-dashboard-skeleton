import React from 'react';
import { Radio, Clock } from 'lucide-react';

export default function HeroSection({ dataSourceLabel, isSampleMode, lastUpdated }) {
  return (
    <section className="hero-card animate-in">
      <div>
        <div className="hero-eyebrow">
          <Radio size={13} />
          <span>{isSampleMode ? 'Sample Dataset Preview' : 'Custom JSON Loaded'}</span>
        </div>
        <h1 className="hero-title">
          Cryptographic <em>Intelligence</em> Center
        </h1>
        <p className="hero-desc">
          Continuous Cryptographic Bill of Materials (CryptoBOM) visibility across source-code AST
          analysis, ELF binary inspection, and passive Go TLS network telemetry on port 4433.
        </p>
      </div>

      <div className="hero-status-panel">
        <div className="status-pill">
          <span className="pulse-dot" />
          <span>{dataSourceLabel}</span>
        </div>
        <div className="last-updated">
          <Clock size={12} style={{ verticalAlign: '-2px', marginRight: 5 }} />
          Last updated: {lastUpdated}
        </div>
      </div>
    </section>
  );
}
