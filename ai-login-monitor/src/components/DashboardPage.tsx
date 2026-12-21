import {useEffect, useMemo, useRef, useState} from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  Download,
  Search,
  Shield,
  X,
} from 'lucide-react';
import type {DashboardData, LoginAttempt, SessionInfo} from '../types';
import {Topbar} from './Topbar';

interface DashboardPageProps {
  session: SessionInfo;
  onNavigate: (path: '/' | '/dashboard' | '/system') => void;
  onSignOut: () => void;
  onUnauthorized: () => void;
}

type OutcomeFilter = 'all' | 'success' | 'failed' | 'suspicious' | 'blocked';

function formatRelativeTime(isoString: string | null): string {
  if (!isoString) return 'UTC';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return 'UTC';

  const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
  if (Math.abs(diffSec) < 45) return 'just now';
  const mins = Math.round(diffSec / 60);
  if (Math.abs(mins) < 60) return mins > 0 ? `${mins}m ago` : `in ${Math.abs(mins)}m`;
  const hours = Math.round(mins / 60);
  if (Math.abs(hours) < 24) return hours > 0 ? `${hours}h ago` : `in ${Math.abs(hours)}h`;
  const days = Math.round(hours / 24);
  return days > 0 ? `${days}d ago` : `in ${Math.abs(days)}d`;
}

function formatUtcTimestamp(isoString: string | null): string {
  if (!isoString) return '—';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return '—';
  const yyyy = date.getUTCFullYear();
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const min = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${ss}`;
}

function csvCell(value: string | number | boolean | null | undefined): string {
  const str = String(value == null ? '' : value);
  return `"${str.replace(/"/g, '""')}"`;
}

export function DashboardPage({
  session,
  onNavigate,
  onSignOut,
  onUnauthorized,
}: DashboardPageProps) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<OutcomeFilter>('all');
  const [selectedAttempt, setSelectedAttempt] = useState<LoginAttempt | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  function showToast(message: string) {
    setToastMessage(message);
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToastMessage(null), 2200);
  }

  async function loadDashboard() {
    setLoading(true);
    try {
      const response = await fetch('/api/dashboard', {credentials: 'include'});
      if (response.status === 401) {
        onUnauthorized();
        return;
      }
      if (!response.ok) {
        showToast('Failed to load telemetry data');
        return;
      }
      setData((await response.json()) as DashboardData);
    } catch {
      showToast('Unable to reach server');
    } finally {
      setLoading(false);
    }
  }

  async function handleUnblock(target: string) {
    try {
      const response = await fetch(`/unblock/${encodeURIComponent(target)}`, {
        method: 'POST',
        credentials: 'include',
        headers: {Accept: 'application/json'},
      });
      if (response.status === 401) {
        onUnauthorized();
        return;
      }
      if (response.ok) {
        showToast(`Unblocked ${target}`);
        void loadDashboard();
      } else {
        showToast(`Could not unblock ${target}`);
      }
    } catch {
      showToast('Unable to reach server');
    }
  }

  useEffect(() => {
    void loadDashboard();
    return () => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    };
  }, []);

  // Live 1-second countdown tick for active temporary blocks
  useEffect(() => {
    const hasActive = (data?.active_blocks || []).some((b) => b.remaining_seconds > 0);
    if (!hasActive) return;
    const timer = window.setInterval(() => {
      setData((prev) => {
        if (!prev) return prev;
        const updatedBlocks = prev.active_blocks
          .map((b) => ({...b, remaining_seconds: Math.max(0, b.remaining_seconds - 1)}))
          .filter((b) => b.remaining_seconds > 0);
        return {
          ...prev,
          active_blocks: updatedBlocks,
          stats: {
            ...prev.stats,
            active_block_count: updatedBlocks.length,
          },
        };
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [Boolean(data?.active_blocks.length)]);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === '/' && document.activeElement !== searchInputRef.current) {
        const tag = (document.activeElement?.tagName || '').toUpperCase();
        if (tag !== 'INPUT' && tag !== 'TEXTAREA') {
          event.preventDefault();
          searchInputRef.current?.focus();
        }
      } else if (event.key === 'Escape') {
        setSelectedAttempt(null);
      }
    }
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, []);

  const filteredAttempts = useMemo(() => {
    const rows = data?.attempts || [];
    const q = search.trim().toLowerCase();
    return rows.filter((attempt) => {
      const matchesQuery =
        !q ||
        attempt.username.toLowerCase().includes(q) ||
        attempt.ip_address.toLowerCase().includes(q) ||
        attempt.action_taken.toLowerCase().includes(q) ||
        (attempt.ai_explanation || '').toLowerCase().includes(q);
      const matchesStatus =
        filter === 'all'
          ? true
          : filter === 'suspicious'
            ? attempt.prediction === 'Suspicious'
            : filter === 'blocked'
              ? attempt.action_taken === 'Temp Blocked'
              : filter === 'success'
                ? attempt.success
                : !attempt.success;
      return matchesQuery && matchesStatus;
    });
  }, [data, search, filter]);

  function handleCopyIp(ip: string) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(ip).then(
        () => showToast(`Copied IP ${ip}`),
        () => showToast(`IP: ${ip}`),
      );
    } else {
      showToast(`IP: ${ip}`);
    }
  }

  function handleExportCsv() {
    if (!filteredAttempts.length) {
      showToast('No visible rows to export');
      return;
    }
    const lines = [
      [
        'id',
        'username',
        'ip_address',
        'timestamp',
        'outcome',
        'prediction',
        'risk_score_pct',
        'action_taken',
        'ai_explanation',
      ].join(','),
    ];
    for (const attempt of filteredAttempts) {
      lines.push(
        [
          csvCell(attempt.id),
          csvCell(attempt.username),
          csvCell(attempt.ip_address),
          csvCell(attempt.timestamp),
          csvCell(attempt.success ? 'Authenticated' : 'Failed'),
          csvCell(attempt.prediction),
          csvCell(attempt.risk_score),
          csvCell(attempt.action_taken),
          csvCell(attempt.ai_explanation),
        ].join(','),
      );
    }
    const blob = new Blob([lines.join('\n')], {type: 'text/csv;charset=utf-8;'});
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'login-activity.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showToast(`Exported ${filteredAttempts.length} events to CSV`);
  }

  const stats = data?.stats;
  const totalLoaded = data?.attempts.length || 0;
  const aiEngine = data?.ai_engine;
  const activeBlocks = data?.active_blocks || [];

  return (
    <>
      <Topbar
        sectionLabel="Security Telemetry & Adaptive Response"
        instanceId={data?.instance_id || session.instance_id}
        runtimeMode={data?.runtime_mode || session.runtime_mode}
        currentRoute="/dashboard"
        isAuthenticated={session.is_authenticated}
        onNavigate={onNavigate}
        onRefresh={() => void loadDashboard()}
        onSignOut={onSignOut}
      />

      <main className="page-shell">
        <div className="page-header">
          <div>
            <div className="page-eyebrow">Explainable AI &amp; Adaptive Auto-Response</div>
            <h1 className="page-title">Login Activity Dashboard</h1>
            <p className="page-subtitle">
              Real-time audit trail scored by Isolation Forest with automated Allowed, Challenge
              Required, and Temp Blocked responses.
            </p>
          </div>

          <div className="header-meta">
            {aiEngine && (
              <span className="meta-chip">
                <span className="status-dot" />
                {aiEngine.algorithm}: {aiEngine.status}
              </span>
            )}
            <button type="button" className="btn" onClick={handleExportCsv}>
              <Download size={14} strokeWidth={1.8} />
              Export CSV
            </button>
          </div>
        </div>

        {activeBlocks.length > 0 && (
          <section className="active-blocks-strip" aria-label="Active temporary blocks">
            <div className="active-blocks-head">
              <strong>Active Temporary Blocks ({activeBlocks.length})</strong>
              <span>High-risk IPs/users (&gt;75% risk) are automatically blocked for 5 minutes.</span>
            </div>
            <div className="active-blocks-list">
              {activeBlocks.map((blk) => (
                <div className="active-block-chip" key={blk.id}>
                  <span className="badge badge-danger">
                    <span className="badge-dot" />
                    Temp Blocked
                  </span>
                  <span className="mono">
                    <strong>{blk.target}</strong>
                  </span>
                  <span className="mono block-timer">({blk.remaining_seconds}s left)</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void handleUnblock(blk.target)}
                  >
                    Unblock
                  </button>
                </div>
              ))}
            </div>
          </section>
        )}

        <section className="kpi-grid" aria-label="Authentication metrics">
          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Total Login Attempts</span>
              <span className="kpi-icon" aria-hidden="true">
                <Activity size={15} strokeWidth={1.8} />
              </span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value">{stats ? stats.total : '—'}</span>
              <span className="kpi-delta">
                {stats ? stats.unique_users : 0}{' '}
                {stats?.unique_users === 1 ? 'account' : 'accounts'}
              </span>
            </div>
            <div className="kpi-foot">
              <span>
                Audit table <code className="mono">login_attempts</code>
              </span>
              <span>Recent 100 loaded</span>
            </div>
          </article>

          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Authenticated Sessions</span>
              <span className="kpi-icon is-success" aria-hidden="true">
                <Check size={15} strokeWidth={2} />
              </span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value">{stats ? stats.success : '—'}</span>
              <span className="kpi-delta is-success">
                {stats ? `${stats.success_rate}% pass rate` : '—'}
              </span>
            </div>
            <div className="kpi-foot">
              <span>Verified credentials</span>
              <span>Success ratio</span>
            </div>
          </article>

          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Challenge Required</span>
              <span className="kpi-icon" aria-hidden="true">
                <AlertTriangle size={15} strokeWidth={2} />
              </span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value">{stats ? stats.challenge_count : '—'}</span>
              <span className="kpi-delta">41–75% risk band</span>
            </div>
            <div className="kpi-foot">
              <span>Step-up verification</span>
              <span>{stats?.failed ?? 0} total failed</span>
            </div>
          </article>

          <article className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Active Temp Blocks</span>
              <span
                className={`kpi-icon ${stats && stats.active_block_count > 0 ? 'is-danger' : ''}`}
                aria-hidden="true"
              >
                <Shield size={15} strokeWidth={1.8} />
              </span>
            </div>
            <div className="kpi-value-row">
              <span className="kpi-value">{stats ? stats.active_block_count : '—'}</span>
              <span
                className={`kpi-delta ${stats && stats.active_block_count > 0 ? 'is-danger' : ''}`}
              >
                {stats && stats.avg_risk_score !== null
                  ? `Avg risk ${stats.avg_risk_score}%`
                  : 'Awaiting events'}
              </span>
            </div>
            <div className="kpi-foot">
              <span>{stats?.blocked_count ?? 0} blocked events</span>
              <span>{stats?.suspicious_count ?? 0} suspicious</span>
            </div>
          </article>
        </section>

        <section className="telemetry-grid" aria-label="Traffic and source breakdown">
          <div className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Authentication Volume Timeline</h2>
                <p className="panel-subtitle">
                  Chronological distribution across recent UTC intervals
                </p>
              </div>
              <div className="chart-legend">
                <span className="legend-item">
                  <span className="legend-swatch success" />
                  Authenticated
                </span>
                <span className="legend-item">
                  <span className="legend-swatch failed" />
                  Failed
                </span>
              </div>
            </div>
            <div className="chart-body">
              {data && data.timeline_buckets.length > 0 ? (
                <>
                  <div className="timeline-bars" role="img" aria-label="Authentication attempts over time">
                    {data.timeline_buckets.map((bucket) => (
                      <div className="timeline-col" key={`${bucket.label}-${bucket.range_end}`}>
                        <div className="timeline-tooltip mono">
                          {bucket.label}–{bucket.range_end} UTC &middot; {bucket.success} ok /{' '}
                          {bucket.failed} fail
                        </div>
                        <div className="timeline-stack">
                          {bucket.total === 0 ? (
                            <div className="bar-empty" />
                          ) : (
                            <>
                              {bucket.failed > 0 && (
                                <div
                                  className="bar-segment is-failed"
                                  style={{height: `${bucket.failed_pct}%`}}
                                />
                              )}
                              {bucket.success > 0 && (
                                <div
                                  className="bar-segment is-success"
                                  style={{height: `${bucket.success_pct}%`}}
                                />
                              )}
                            </>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="timeline-axis">
                    {data.timeline_buckets.map((bucket, idx) => (
                      <span className="axis-label" key={`axis-${idx}`}>
                        {idx % 2 === 0 || idx === data.timeline_buckets.length - 1
                          ? bucket.label
                          : ''}
                      </span>
                    ))}
                  </div>
                </>
              ) : (
                <div className="empty-state">
                  <h4>No timeline telemetry yet</h4>
                  <p>Authenticate via the Login Portal to populate volume intervals.</p>
                </div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Source &amp; Account Footprint</h2>
                <p className="panel-subtitle">Most active client IP addresses and usernames</p>
              </div>
            </div>
            <div className="source-body">
              {data && data.top_ips.length > 0 ? (
                <>
                  {data.top_ips.map((item) => (
                    <div className="source-item" key={item.ip}>
                      <div className="source-row">
                        <span className="source-ip">{item.ip}</span>
                        <span className="source-counts">
                          <span>
                            {item.total} {item.total === 1 ? 'req' : 'reqs'}
                          </span>
                          {item.failed > 0 && (
                            <span className="source-fail-tag">
                              &middot; {item.failed} failed
                            </span>
                          )}
                        </span>
                      </div>
                      <div className="source-track">
                        <div
                          className={`source-fill ${item.failed > 0 ? 'has-fails' : ''}`}
                          style={{width: `${item.bar_pct}%`}}
                        />
                      </div>
                    </div>
                  ))}

                  {data.top_users.length > 0 && (
                    <>
                      <div className="sub-section-title">Targeted Accounts</div>
                      <div className="user-chip-row">
                        {data.top_users.map((user) => (
                          <span className="user-chip" key={user.username}>
                            <strong>{user.username}</strong>
                            <span className="mono">{user.count}</span>
                          </span>
                        ))}
                      </div>
                    </>
                  )}
                </>
              ) : (
                <div className="empty-state">
                  <h4>No origins recorded</h4>
                  <p>Client IPs will appear here after the first login event.</p>
                </div>
              )}
            </div>
          </div>
        </section>

        <section className="panel" aria-label="Login activity log">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Login Activity Log</h2>
              <p className="panel-subtitle">
                Click any row to inspect the full AI security explanation, adaptive action, and raw
                record.
              </p>
            </div>

            <div className="table-toolbar">
              <div className="search-box">
                <Search size={14} strokeWidth={2} />
                <input
                  ref={searchInputRef}
                  type="text"
                  className="search-input"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter user, IP, or AI reason..."
                  aria-label="Filter login attempts"
                />
                <span className="search-kbd">/</span>
              </div>

              <div className="segmented" role="group" aria-label="Filter by outcome">
                {(['all', 'success', 'failed', 'suspicious', 'blocked'] as OutcomeFilter[]).map(
                  (key) => (
                    <button
                      key={key}
                      type="button"
                      className={`seg-btn ${filter === key ? 'is-active' : ''}`}
                      onClick={() => setFilter(key)}
                    >
                      {key === 'all'
                        ? 'All'
                        : key === 'success'
                          ? 'Authenticated'
                          : key === 'failed'
                            ? 'Failed'
                            : key === 'suspicious'
                              ? 'Suspicious'
                              : 'Blocked'}
                    </button>
                  ),
                )}
              </div>
            </div>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Event ID</th>
                  <th>Account</th>
                  <th>Source IP</th>
                  <th>Timestamp (UTC)</th>
                  <th>AI Risk Score</th>
                  <th>Action Taken</th>
                  <th>AI Security Explanation</th>
                </tr>
              </thead>
              <tbody>
                {!loading &&
                  filteredAttempts.map((attempt) => {
                    const risk = attempt.risk_score;
                    const action = attempt.action_taken;
                    const riskBadgeClass =
                      attempt.prediction === 'Suspicious' || risk >= 76
                        ? 'badge-danger'
                        : risk >= 41
                          ? 'badge-warning'
                          : 'badge-success';
                    const riskFillClass =
                      risk >= 76 ? 'is-high' : risk >= 41 ? 'is-medium' : '';
                    const actionBadgeClass =
                      action === 'Temp Blocked'
                        ? 'badge-danger'
                        : action === 'Challenge Required'
                          ? 'badge-warning'
                          : 'badge-success';

                    return (
                      <tr key={attempt.id} onClick={() => setSelectedAttempt(attempt)}>
                        <td>
                          <span className="event-id">
                            #{String(attempt.id).padStart(4, '0')}
                          </span>
                        </td>
                        <td>
                          <div className="account-cell">
                            <span className="avatar-badge">
                              {(attempt.username || '?').slice(0, 2)}
                            </span>
                            <span className="account-name">{attempt.username}</span>
                          </div>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="ip-pill"
                            title="Copy IP address"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleCopyIp(attempt.ip_address);
                            }}
                          >
                            {attempt.ip_address}
                          </button>
                        </td>
                        <td>
                          <span className="ts-primary">
                            {formatUtcTimestamp(attempt.timestamp)}
                          </span>
                          <span className="ts-relative">
                            {formatRelativeTime(attempt.timestamp)}
                          </span>
                        </td>
                        <td>
                          <div className="risk-meter">
                            <span className={`badge ${riskBadgeClass}`}>
                              {attempt.prediction}
                            </span>
                            <span className="risk-track">
                              <span
                                className={`risk-fill ${riskFillClass}`}
                                style={{width: `${Math.min(risk, 100)}%`}}
                              />
                            </span>
                            <span className="risk-pct">{risk}%</span>
                          </div>
                        </td>
                        <td>
                          <div className="action-cell">
                            <span className={`badge ${actionBadgeClass}`}>
                              <span className="badge-dot" />
                              {action}
                            </span>
                            {attempt.is_currently_blocked && (
                              <button
                                type="button"
                                className="btn btn-sm btn-unblock"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void handleUnblock(attempt.ip_address);
                                }}
                              >
                                Unblock
                              </button>
                            )}
                          </div>
                        </td>
                        <td className="ai-explanation-cell" title={attempt.ai_explanation}>
                          {attempt.ai_explanation}
                        </td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>

            {!loading && filteredAttempts.length === 0 && (
              <div className="empty-state">
                <h4>No matching login events</h4>
                <p>
                  {totalLoaded > 0
                    ? 'Adjust your search query or outcome filter to view recorded events.'
                    : 'No authentication attempts have been logged yet.'}
                </p>
                {totalLoaded > 0 && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setSearch('');
                      setFilter('all');
                    }}
                  >
                    Clear filters
                  </button>
                )}
              </div>
            )}
          </div>

          <div className="table-footer">
            <span>
              Showing {filteredAttempts.length} of {totalLoaded} loaded events
            </span>
            <span>
              Total stored in DB: <strong className="mono">{stats?.total ?? 0}</strong>
            </span>
          </div>
        </section>
      </main>

      <div
        className={`drawer-backdrop ${selectedAttempt ? 'is-open' : ''}`}
        onClick={() => setSelectedAttempt(null)}
      />
      <aside
        className={`drawer ${selectedAttempt ? 'is-open' : ''}`}
        aria-hidden={!selectedAttempt}
        aria-label="Event details"
      >
        <div className="drawer-header">
          <div>
            <div className="page-eyebrow drawer-eyebrow">Event Inspector</div>
            <h3 className="panel-title mono">
              Event #{String(selectedAttempt?.id || 0).padStart(4, '0')}
            </h3>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            aria-label="Close inspector"
            onClick={() => setSelectedAttempt(null)}
          >
            <X size={16} strokeWidth={2} />
          </button>
        </div>

        {selectedAttempt && (
          <div className="drawer-body">
            <div className="detail-grid">
              <div className="detail-item">
                <div className="detail-label">Account</div>
                <div className="detail-value">{selectedAttempt.username}</div>
              </div>
              <div className="detail-item">
                <div className="detail-label">Outcome</div>
                <div
                  className={`detail-value ${selectedAttempt.success ? 'is-success' : 'is-danger'}`}
                >
                  {selectedAttempt.success ? 'Authenticated' : 'Failed'}
                </div>
              </div>
              <div className="detail-item">
                <div className="detail-label">Source IP</div>
                <div className="detail-value mono">{selectedAttempt.ip_address}</div>
              </div>
              <div className="detail-item">
                <div className="detail-label">AI Risk &amp; Prediction</div>
                <div
                  className={`detail-value ${
                    selectedAttempt.prediction === 'Suspicious' || selectedAttempt.risk_score >= 76
                      ? 'is-danger'
                      : 'is-success'
                  }`}
                >
                  {selectedAttempt.prediction} ({selectedAttempt.risk_score}%)
                </div>
              </div>
            </div>

            <div className="detail-grid">
              <div className="detail-item">
                <div className="detail-label">Action Taken</div>
                <div className="detail-value">{selectedAttempt.action_taken}</div>
              </div>
              <div className="detail-item">
                <div className="detail-label">Timestamp</div>
                <div className="detail-value mono">
                  {formatUtcTimestamp(selectedAttempt.timestamp)} UTC
                </div>
              </div>
            </div>

            <div
              className={`detail-explanation-box ${
                selectedAttempt.action_taken === 'Temp Blocked' ||
                selectedAttempt.prediction === 'Suspicious'
                  ? 'is-suspicious'
                  : ''
              }`}
            >
              <div className="detail-label">AI Security Explanation</div>
              <div className="detail-explanation-text">{selectedAttempt.ai_explanation}</div>
            </div>

            <div>
              <div className="detail-label detail-label-spaced">Raw Telemetry Record</div>
              <pre className="raw-payload">{JSON.stringify(selectedAttempt, null, 2)}</pre>
            </div>
          </div>
        )}
      </aside>

      <div
        className={`toast ${toastMessage ? 'is-visible' : ''}`}
        role="status"
        aria-live="polite"
      >
        {toastMessage || ''}
      </div>
    </>
  );
}
