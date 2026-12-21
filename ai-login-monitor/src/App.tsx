import {useCallback, useEffect, useState} from 'react';
import {DashboardPage} from './components/DashboardPage';
import {LoginPage} from './components/LoginPage';
import {SystemPage} from './components/SystemPage';
import type {SessionInfo} from './types';

type AppRoute = '/' | '/dashboard' | '/system';

function normalizeRoute(pathname: string): AppRoute {
  if (pathname === '/dashboard') return '/dashboard';
  if (pathname === '/system') return '/system';
  return '/';
}

export default function App() {
  const [route, setRoute] = useState<AppRoute>(() => normalizeRoute(window.location.pathname));
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const showNotice = useCallback((message: string) => {
    setToast(message);
    window.setTimeout(() => {
      setToast((prev) => (prev === message ? null : prev));
    }, 2400);
  }, []);

  const fetchSession = useCallback(async () => {
    try {
      const response = await fetch('/api/session', {credentials: 'include'});
      if (response.ok) {
        const info = (await response.json()) as SessionInfo;
        setSession(info);
        return info;
      }
    } catch {
      // keep fallback session state
    }
    const fallback: SessionInfo = {
      is_authenticated: false,
      username: null,
      instance_id: 'local',
      runtime_mode: 'Virtual Machine / Native Host',
    };
    setSession(fallback);
    return fallback;
  }, []);

  useEffect(() => {
    void fetchSession();
  }, [fetchSession]);

  useEffect(() => {
    function handlePopState() {
      setRoute(normalizeRoute(window.location.pathname));
    }
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const navigate = useCallback(
    (target: AppRoute) => {
      if ((target === '/dashboard' || target === '/system') && !session?.is_authenticated) {
        showNotice('Sign in first to access the protected dashboard.');
        if (window.location.pathname !== '/') {
          window.history.pushState({}, '', '/');
        }
        setRoute('/');
        return;
      }
      if (window.location.pathname !== target) {
        window.history.pushState({}, '', target);
      }
      setRoute(target);
    },
    [session?.is_authenticated, showNotice],
  );

  const handleAuthenticated = useCallback((username: string) => {
    setSession((prev) =>
      prev
        ? {...prev, is_authenticated: true, username}
        : {
            is_authenticated: true,
            username,
            instance_id: 'local',
            runtime_mode: 'Virtual Machine / Native Host',
          },
    );
  }, []);

  const handleSignOut = useCallback(async () => {
    try {
      await fetch('/api/logout', {method: 'POST', credentials: 'include'});
    } catch {
      // ignore network failure during sign-out
    }
    setSession((prev) => (prev ? {...prev, is_authenticated: false, username: null} : null));
    if (window.location.pathname !== '/') {
      window.history.pushState({}, '', '/');
    }
    setRoute('/');
  }, []);

  const handleUnauthorized = useCallback(() => {
    setSession((prev) => (prev ? {...prev, is_authenticated: false, username: null} : null));
    if (window.location.pathname !== '/') {
      window.history.pushState({}, '', '/');
    }
    setRoute('/');
    showNotice('Please sign in to continue.');
  }, [showNotice]);

  if (!session) {
    return null;
  }

  const effectiveRoute: AppRoute =
    (route === '/dashboard' || route === '/system') && !session.is_authenticated ? '/' : route;

  return (
    <>
      {effectiveRoute === '/dashboard' && (
        <DashboardPage
          session={session}
          onNavigate={navigate}
          onSignOut={() => void handleSignOut()}
          onUnauthorized={handleUnauthorized}
        />
      )}

      {effectiveRoute === '/system' && (
        <SystemPage
          session={session}
          onNavigate={navigate}
          onSignOut={() => void handleSignOut()}
          onUnauthorized={handleUnauthorized}
        />
      )}

      {effectiveRoute === '/' && (
        <LoginPage
          session={session}
          onNavigate={navigate}
          onAuthenticated={handleAuthenticated}
          onSignOut={() => void handleSignOut()}
        />
      )}

      <div className={`toast ${toast ? 'is-visible' : ''}`} role="status" aria-live="polite">
        {toast || ''}
      </div>
    </>
  );
}
