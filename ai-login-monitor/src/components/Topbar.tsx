import {ArrowRight, RefreshCw, ShieldCheck} from 'lucide-react';

interface TopbarProps {
  sectionLabel: string;
  instanceId: string;
  runtimeMode: string;
  currentRoute: '/' | '/dashboard' | '/system';
  isAuthenticated: boolean;
  onNavigate: (path: '/' | '/dashboard' | '/system') => void;
  onRefresh?: () => void;
  onSignOut: () => void;
}

export function Topbar({
  sectionLabel,
  instanceId,
  runtimeMode,
  currentRoute,
  isAuthenticated,
  onNavigate,
  onRefresh,
  onSignOut,
}: TopbarProps) {
  return (
    <header className="topbar">
      <div className="topbar-inner">
        <div className="brand-group">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={16} strokeWidth={2} />
          </span>
          <span className="brand-title">AI Login Monitor</span>
          <span className="brand-divider" />
          <span className="brand-section">{sectionLabel}</span>
        </div>

        <div className="topbar-actions">
          <span
            className="status-pill mono"
            title={`Serving container or VM hostname (${runtimeMode})`}
          >
            <span className="status-dot" />
            Node: {instanceId}
          </span>

          {currentRoute === '/' && (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => onNavigate('/dashboard')}
              >
                Activity Dashboard
                <ArrowRight size={14} strokeWidth={2} />
              </button>
              {isAuthenticated && (
                <>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => onNavigate('/system')}
                  >
                    System &amp; Threats
                  </button>
                  <button type="button" className="btn btn-ghost" onClick={onSignOut}>
                    Sign Out
                  </button>
                </>
              )}
            </>
          )}

          {currentRoute === '/dashboard' && (
            <>
              <button
                type="button"
                className="btn"
                title="Inspect cloud runtime health and brute-force alerts"
                onClick={() => onNavigate('/system')}
              >
                System &amp; Threats
              </button>
              {onRefresh && (
                <button
                  type="button"
                  className="btn"
                  title="Reload latest database events"
                  onClick={onRefresh}
                >
                  <RefreshCw size={14} strokeWidth={2} />
                  Refresh
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => onNavigate('/')}
              >
                Login Portal
              </button>
              <button type="button" className="btn btn-ghost" onClick={onSignOut}>
                Sign Out
              </button>
            </>
          )}

          {currentRoute === '/system' && (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => onNavigate('/dashboard')}
              >
                Activity Dashboard
              </button>
              {onRefresh && (
                <button type="button" className="btn" onClick={onRefresh}>
                  Refresh
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => onNavigate('/')}
              >
                Login Portal
              </button>
              <button type="button" className="btn btn-ghost" onClick={onSignOut}>
                Sign Out
              </button>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
