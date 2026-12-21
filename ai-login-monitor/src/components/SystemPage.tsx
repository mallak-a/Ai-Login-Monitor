import {useEffect, useState} from 'react';
import type {SessionInfo, SystemData} from '../types';
import {Topbar} from './Topbar';

interface SystemPageProps {
  session: SessionInfo;
  onNavigate: (path: '/' | '/dashboard' | '/system') => void;
  onSignOut: () => void;
  onUnauthorized: () => void;
}

export function SystemPage({
  session,
  onNavigate,
  onSignOut,
  onUnauthorized,
}: SystemPageProps) {
  const [data, setData] = useState<SystemData | null>(null);
  const [loading, setLoading] = useState(true);

  async function loadSystem() {
    setLoading(true);
    try {
      const response = await fetch('/api/system', {credentials: 'include'});
      if (response.status === 401) {
        onUnauthorized();
        return;
      }
      if (response.ok) {
        setData((await response.json()) as SystemData);
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleUnblock(target: string) {
    const response = await fetch(`/unblock/${encodeURIComponent(target)}`, {
      method: 'POST',
      credentials: 'include',
      headers: {Accept: 'application/json'},
    });
    if (response.ok) {
      void loadSystem();
    }
  }

  useEffect(() => {
    void loadSystem();
  }, []);

  const runtime = data?.runtime;
  const aiEngine = data?.ai_engine;

  return (
    <>
      <Topbar
        sectionLabel="Cloud Runtime & Threat Console"
        instanceId={runtime?.instance_id || session.instance_id}
        runtimeMode={runtime?.deployment_mode || session.runtime_mode}
        currentRoute="/system"
        isAuthenticated={session.is_authenticated}
        onNavigate={onNavigate}
        onRefresh={() => void loadSystem()}
        onSignOut={onSignOut}
      />

      <main className="page-shell">
        <div className="page-header">
          <div>
            <div className="page-eyebrow">Cloud Infrastructure &amp; Adaptive Auto-Response</div>
            <h1 className="page-title">System &amp; Threat Console</h1>
            <p className="page-subtitle">
              Live container/Pod identity, audit store telemetry, AI engine status, and active
              cooldown blocks.
            </p>
          </div>

          <div className="header-meta">
            <a href="/health" target="_blank" rel="noopener noreferrer" className="btn mono">
              GET /health JSON
            </a>
          </div>
        </div>

        {aiEngine && (
          <section className="ai-status-banner" aria-label="AI Engine status">
            <div className="ai-status-left">
              <span className="badge badge-success">
                <span className="badge-dot" />
                {aiEngine.algorithm}: {aiEngine.status}
              </span>
              <div className="ai-status-copy">
                <strong>Explainable Anomaly Detection &amp; Adaptive Policy ({aiEngine.library})</strong>
                <span>
                  Auto-trained on {aiEngine.baseline_samples} normal samples ({aiEngine.n_estimators}{' '}
                  trees) &middot; Response tiers: <strong className="mono">0–40% Allowed</strong>,{' '}
                  <strong className="mono">41–75% Challenge Required</strong>,{' '}
                  <strong className="mono">
                    76–100% Temp Blocked ({aiEngine.block_minutes} min)
                  </strong>
                </span>
              </div>
            </div>
            <div className="ai-status-right mono">
              {data?.otp_status && <span>Gmail OTP: {data.otp_status.mode} &middot; </span>}
              {aiEngine.trained_at
                ? `Trained UTC: ${aiEngine.trained_at.slice(0, 19).replace('T', ' ')}`
                : 'Ready'}
            </div>
          </section>
        )}

        <section className="kpi-grid" aria-label="Cloud runtime metrics">
          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Serving Instance (Hostname / Pod)</span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value mono kpi-value-instance">
                {runtime?.instance_id || session.instance_id}
              </span>
            </div>
            <div className="kpi-foot">
              <span>
                Mode: <strong>{runtime?.deployment_mode || session.runtime_mode}</strong>
              </span>
              <span>{runtime?.runtime_version || '—'}</span>
            </div>
          </article>

          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Audit Data Store</span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value">
                {runtime ? `${runtime.db_latency_ms} ms` : '—'}
              </span>
              <span className={`kpi-delta ${runtime?.db_ok ? 'is-success' : 'is-danger'}`}>
                {runtime?.db_status || 'Checking...'}
              </span>
            </div>
            <div className="kpi-foot">
              <span className="mono">{runtime?.db_endpoint || '—'}</span>
              <span>{runtime?.db_version || '—'}</span>
            </div>
          </article>

          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Persisted Audit Records</span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value">{runtime ? runtime.total_attempts : '—'}</span>
              <span className="kpi-delta">
                {runtime ? runtime.total_users : 0} registered{' '}
                {runtime?.total_users === 1 ? 'user' : 'users'}
              </span>
            </div>
            <div className="kpi-foot">
              <span>Failed events: {runtime?.failed_attempts ?? 0}</span>
              <span>In-memory preview</span>
            </div>
          </article>

          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Active Temp Blocks</span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value">{runtime ? runtime.active_block_count : '—'}</span>
              <span
                className={`kpi-delta ${runtime && runtime.active_block_count > 0 ? 'is-danger' : 'is-success'}`}
              >
                {runtime?.flagged_ip_count ?? 0} brute-force alerts
              </span>
            </div>
            <div className="kpi-foot">
              <span>
                Your IP: <code className="mono">{runtime?.client_ip || '—'}</code>
              </span>
              <span>5-min auto cooldown</span>
            </div>
          </article>
        </section>

        <section className="panel" aria-label="Flagged threat sources">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Flagged Sources &amp; Active Temporary Blocks</h2>
              <p className="panel-subtitle">
                Origins with 3+ failed attempts are escalated; temporarily blocked IPs can be
                unblocked immediately.
              </p>
            </div>
          </div>

          <div className="table-wrap">
            {!loading && data && data.flagged_sources.length > 0 ? (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Source IP</th>
                    <th>Alert Status</th>
                    <th>Failed / Total</th>
                    <th>Peak AI Risk Score</th>
                    <th>Targeted Accounts</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {data.flagged_sources.map((src) => {
                    const fillClass =
                      src.max_risk >= 76 ? 'is-high' : src.max_risk >= 41 ? 'is-medium' : '';
                    return (
                      <tr key={src.ip}>
                        <td>
                          <span className="ip-pill mono">{src.ip}</span>
                        </td>
                        <td>
                          {src.is_blocked ? (
                            <span className="badge badge-danger">
                              <span className="badge-dot" />
                              Temp Blocked
                            </span>
                          ) : (
                            <span
                              className={`badge ${src.is_critical ? 'badge-danger' : 'badge-warning'}`}
                            >
                              <span className="badge-dot" />
                              {src.severity}
                            </span>
                          )}
                        </td>
                        <td className="mono">
                          <strong>{src.failed}</strong> / {src.total}
                        </td>
                        <td>
                          <div className="risk-meter">
                            <span className="risk-track">
                              <span
                                className={`risk-fill ${fillClass}`}
                                style={{width: `${Math.min(src.max_risk, 100)}%`}}
                              />
                            </span>
                            <span>{src.max_risk}%</span>
                          </div>
                        </td>
                        <td>
                          <span className="target-badge-list">
                            {src.targets.slice(0, 4).map((uname) => (
                              <span className="badge badge-neutral mono" key={uname}>
                                {uname}
                              </span>
                            ))}
                          </span>
                        </td>
                        <td>
                          {src.is_blocked ? (
                            <button
                              type="button"
                              className="btn btn-sm btn-unblock"
                              onClick={() => void handleUnblock(src.ip)}
                            >
                              Unblock
                            </button>
                          ) : (
                            <span className="badge badge-neutral">Clear</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            ) : (
              <div className="empty-state">
                <h4>No failed login origins detected yet</h4>
                <p>
                  Submit invalid credentials on the Login Portal to observe real-time Isolation
                  Forest risk scoring and adaptive auto-response.
                </p>
              </div>
            )}
          </div>
        </section>
      </main>
    </>
  );
}
