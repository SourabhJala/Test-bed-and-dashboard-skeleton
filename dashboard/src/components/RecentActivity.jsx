import React from 'react';
import { Activity } from 'lucide-react';

export default function RecentActivity({ events }) {
  return (
    <section className="card animate-in" aria-label="Recent Activity">
      <div className="card-header">
        <div>
          <h3 className="card-title">Recent Sample Activity</h3>
          <p className="card-subtitle">
            Illustrative discoveries across testbed modules and TLS 4433 traffic
          </p>
        </div>
        <Activity size={18} color="var(--accent)" />
      </div>

      <div className="activity-list">
        {events.map((event) => (
          <div className="activity-item" key={event.id}>
            <div className="activity-left">
              <span className={`activity-dot ${event.severity}`} />
              <div>
                <p className="activity-title">{event.title}</p>
                <p className="activity-detail">{event.detail}</p>
              </div>
            </div>
            <div className="activity-right">
              <span className={`badge badge-source-${event.type}`}>{event.badge}</span>
              <span className="activity-time">{event.timestamp}</span>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
