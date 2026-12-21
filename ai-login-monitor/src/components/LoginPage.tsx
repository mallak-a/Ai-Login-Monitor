import {type FormEvent, useEffect, useState} from 'react';
import {type User} from 'firebase/auth';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Lock,
  Mail,
  Shield,
} from 'lucide-react';
import {
  clearAccessToken,
  getAccessToken,
  googleSignIn,
  googleSignOut,
  initGoogleAuth,
} from '../lib/googleAuth';
import type {SessionInfo} from '../types';
import {Topbar} from './Topbar';

interface LoginPageProps {
  session: SessionInfo;
  onNavigate: (path: '/' | '/dashboard' | '/system') => void;
  onAuthenticated: (username: string) => void;
  onSignOut: () => void;
}

interface AuthBanner {
  status: 'success' | 'error' | 'challenge' | 'blocked';
  message: string;
  explanation?: string;
}

function formatCountdown(totalSeconds: number): string {
  const safe = Math.max(0, totalSeconds);
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function LoginPage({
  session,
  onNavigate,
  onAuthenticated,
  onSignOut,
}: LoginPageProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [otpEmail, setOtpEmail] = useState('');
  const [verificationCode, setVerificationCode] = useState('');
  const [otpPending, setOtpPending] = useState(false);
  const [otpSent, setOtpSent] = useState(false);
  const [otpMaskedEmail, setOtpMaskedEmail] = useState('');
  const [challengeSecondsLeft, setChallengeSecondsLeft] = useState(0);
  const [resendSecondsLeft, setResendSecondsLeft] = useState(0);
  const [blockSecondsLeft, setBlockSecondsLeft] = useState(0);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [sendingOtp, setSendingOtp] = useState(false);
  const [banner, setBanner] = useState<AuthBanner | null>(null);

  // Google Auth / Gmail state (OAuth access token kept strictly in memory)
  const [googleUser, setGoogleUser] = useState<User | null>(null);
  const [googleToken, setGoogleToken] = useState<string | null>(() => getAccessToken());
  const [connectingGoogle, setConnectingGoogle] = useState(false);
  const [pendingSendEmail, setPendingSendEmail] = useState<string | null>(null);

  useEffect(() => {
    const unsubscribe = initGoogleAuth(
      (signedInUser, accessToken) => {
        setGoogleUser(signedInUser);
        setGoogleToken(accessToken);
        if (signedInUser.email) {
          setOtpEmail((prev) => prev || signedInUser.email || '');
        }
      },
      () => {
        setGoogleUser(null);
        setGoogleToken(null);
      },
    );
    return unsubscribe;
  }, []);

  // Live 1-second countdown for Temp Blocked cooldown
  useEffect(() => {
    if (blockSecondsLeft <= 0) return;
    const timer = window.setInterval(() => {
      setBlockSecondsLeft((prev) => {
        if (prev <= 1) {
          setBanner({
            status: 'success',
            message: 'Cooldown ended — you can try signing in again now.',
          });
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [blockSecondsLeft > 0]);

  // Live 1-second countdown for OTP step-up challenge expiry
  useEffect(() => {
    if (!otpPending || !otpSent || challengeSecondsLeft <= 0) return;
    const timer = window.setInterval(() => {
      setChallengeSecondsLeft((prev) => {
        if (prev <= 1) {
          resetOtpState();
          setBanner({
            status: 'error',
            message: 'OTP verification code expired. Please sign in again.',
          });
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [otpPending, otpSent, challengeSecondsLeft > 0]);

  // Live 1-second countdown for Gmail resend cooldown
  useEffect(() => {
    if (resendSecondsLeft <= 0) return;
    const timer = window.setInterval(() => {
      setResendSecondsLeft((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resendSecondsLeft > 0]);

  function resetOtpState() {
    setOtpPending(false);
    setOtpSent(false);
    setOtpMaskedEmail('');
    setChallengeSecondsLeft(0);
    setResendSecondsLeft(0);
    setVerificationCode('');
    setPendingSendEmail(null);
  }

  async function handleConnectGoogle() {
    setConnectingGoogle(true);
    try {
      const result = await googleSignIn();
      setGoogleUser(result.user);
      setGoogleToken(result.accessToken);
      if (result.user.email) {
        setOtpEmail((prev) => prev || result.user.email || '');
      }
      setBanner({
        status: 'challenge',
        message: `Gmail connected (${result.user.email || 'Google account'}). Confirm sending your OTP verification email below.`,
      });
    } catch {
      setBanner({
        status: 'error',
        message: 'Google sign-in was cancelled or blocked. Please allow pop-ups and try again.',
      });
    } finally {
      setConnectingGoogle(false);
    }
  }

  async function handleDisconnectGoogle() {
    await googleSignOut();
    setGoogleUser(null);
    setGoogleToken(null);
    setPendingSendEmail(null);
  }

  function requestSendOtpConfirmation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (resendSecondsLeft > 0 && otpSent) return;
    const targetEmail = otpEmail.trim();
    if (!targetEmail) {
      setBanner({
        status: 'error',
        message: 'Enter a valid Gmail / email address first.',
      });
      return;
    }
    if (!googleToken) {
      setBanner({
        status: 'challenge',
        message: 'Please sign in with Google first to send the OTP email through Gmail.',
      });
      return;
    }
    setPendingSendEmail(targetEmail);
  }

  async function confirmAndSendOtp() {
    if (!pendingSendEmail || !googleToken) return;
    const targetEmail = pendingSendEmail;
    setPendingSendEmail(null);
    setSendingOtp(true);
    try {
      const response = await fetch('/api/otp/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${googleToken}`,
        },
        credentials: 'include',
        body: JSON.stringify({email: targetEmail}),
      });
      const data = await response.json();

      if (data.status === 'auth_required') {
        clearAccessToken();
        setGoogleToken(null);
        setBanner({
          status: 'error',
          message: data.message || 'Please sign in with Google again to send emails via Gmail.',
        });
        return;
      }

      if (data.status === 'challenge') {
        setOtpPending(true);
        if (data.otp_sent) {
          setOtpSent(true);
          setOtpMaskedEmail(data.otp_masked_email || '');
          if (data.challenge_expires_seconds) {
            setChallengeSecondsLeft(Number(data.challenge_expires_seconds));
          }
          if (data.otp_resend_seconds) {
            setResendSecondsLeft(Number(data.otp_resend_seconds));
          }
        } else if (data.otp_resend_seconds) {
          setResendSecondsLeft(Number(data.otp_resend_seconds));
        }
        setBanner({
          status: 'challenge',
          message: data.message,
          explanation: data.ai_explanation,
        });
      } else {
        if (response.status === 401 || response.status === 429) {
          resetOtpState();
        }
        setBanner({
          status: 'error',
          message: data.message || 'Could not send Gmail OTP.',
        });
      }
    } catch {
      setBanner({
        status: 'error',
        message: 'Unable to reach Gmail OTP service.',
      });
    } finally {
      setSendingOtp(false);
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (blockSecondsLeft > 0 && !otpPending) return;
    setSubmitting(true);
    try {
      const payload = otpPending && otpSent
        ? {verification_code: verificationCode}
        : {username, password};

      const response = await fetch('/api/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        credentials: 'include',
        body: JSON.stringify(payload),
      });
      const data = await response.json();

      if (response.ok && data.status === 'success') {
        setBanner({
          status: 'success',
          message: data.message,
          explanation: data.ai_explanation,
        });
        setPassword('');
        resetOtpState();
        setBlockSecondsLeft(0);
        onAuthenticated(data.username || username);
      } else if (data.status === 'challenge') {
        setBanner({
          status: 'challenge',
          message: data.message,
          explanation: data.ai_explanation,
        });
        if (data.otp_pending) {
          setOtpPending(true);
          setOtpSent(Boolean(data.otp_sent));
          if (data.otp_email_value) setOtpEmail(data.otp_email_value);
          else if (googleUser?.email) setOtpEmail((prev) => prev || googleUser.email || '');
          if (data.otp_masked_email) setOtpMaskedEmail(data.otp_masked_email);
          if (data.challenge_expires_seconds) {
            setChallengeSecondsLeft(Number(data.challenge_expires_seconds));
          }
          if (data.otp_resend_seconds) {
            setResendSecondsLeft(Number(data.otp_resend_seconds));
          }
        }
      } else if (data.status === 'blocked') {
        const remaining = Number(data.remaining_seconds || 300);
        setBlockSecondsLeft(remaining);
        resetOtpState();
        setBanner({
          status: 'blocked',
          message: 'Temporary cooldown active. Please wait or contact an admin to unblock.',
          explanation: data.ai_explanation,
        });
      } else {
        if (otpPending && response.status === 403) {
          resetOtpState();
        }
        setBanner({
          status: 'error',
          message: data.message || 'Authentication failed.',
          explanation: data.ai_explanation,
        });
      }
    } catch {
      setBanner({
        status: 'error',
        message: 'Unable to reach authentication server.',
      });
    } finally {
      setSubmitting(false);
    }
  }

  const isBlocked = blockSecondsLeft > 0;

  return (
    <>
      <Topbar
        sectionLabel="Authentication Gate"
        instanceId={session.instance_id}
        runtimeMode={session.runtime_mode}
        currentRoute="/"
        isAuthenticated={session.is_authenticated}
        onNavigate={onNavigate}
        onSignOut={onSignOut}
      />

      <main className="auth-layout">
        <section className="auth-brief">
          <div className="page-eyebrow">Identity &amp; Adaptive Auto-Response</div>
          <h1 className="auth-brief-title">
            Controlled access with continuous AI protection.
          </h1>
          <p className="auth-brief-copy">
            Every authentication request is scored in real time by an Isolation Forest model and
            routed to the right adaptive response: <strong>Allowed (0–40%)</strong>,{' '}
            <strong>Challenge Required / Gmail OTP (41–75%)</strong>, or{' '}
            <strong>Temp Blocked (76–100%, 5-minute cooldown)</strong>.
          </p>

          <div className="spec-list">
            <div className="spec-item">
              <span className="spec-icon" aria-hidden="true">
                <Lock size={15} strokeWidth={1.8} />
              </span>
              <div>
                <strong>Salted Credential Verification</strong>
                <span>
                  Passwords are checked against stored scrypt hashes without plaintext exposure.
                </span>
              </div>
            </div>

            <div className="spec-item">
              <span className="spec-icon" aria-hidden="true">
                <Activity size={15} strokeWidth={1.8} />
              </span>
              <div>
                <strong>Explainable Isolation Forest Scoring</strong>
                <span>
                  Scores 0–100% risk from login hour, velocity, IP novelty, and failure rate.
                </span>
              </div>
            </div>

            <div className="spec-item">
              <span className="spec-icon" aria-hidden="true">
                <Shield size={15} strokeWidth={1.8} />
              </span>
              <div>
                <strong>Adaptive Gmail OTP Response</strong>
                <span>
                  Sends step-up 6-digit codes via Gmail or enforces automatic 5-minute blocks.
                </span>
              </div>
            </div>
          </div>
        </section>

        <section className="auth-card" aria-label="Sign in form">
          <div className="auth-card-head">
            <h1>
              {otpPending ? 'Gmail OTP verification required' : 'Sign in to continue'}
            </h1>
            <p>
              {otpPending && otpSent
                ? `Enter the 6-digit code sent via Gmail to ${otpMaskedEmail || 'your email'}.`
                : otpPending
                  ? 'Connect Gmail and enter your email address to receive a 6-digit verification code.'
                  : 'Enter your account credentials to authenticate and log a session event.'}
            </p>
          </div>

          {banner && (
            <div
              className={`alert-banner ${
                banner.status === 'success'
                  ? 'is-success'
                  : banner.status === 'challenge'
                    ? 'is-warning'
                    : 'is-error'
              }`}
              role="status"
            >
              {banner.status === 'success' ? (
                <CheckCircle2 size={17} strokeWidth={2} className="alert-icon" />
              ) : banner.status === 'challenge' ? (
                <AlertTriangle size={17} strokeWidth={2} className="alert-icon" />
              ) : (
                <AlertCircle size={17} strokeWidth={2} className="alert-icon" />
              )}
              <div className="alert-body">
                <div>{banner.message}</div>
                {isBlocked && (
                  <div className="countdown-pill mono" aria-live="polite">
                    <Clock size={13} strokeWidth={2} />
                    <span>Time remaining: {formatCountdown(blockSecondsLeft)}</span>
                  </div>
                )}
                {otpPending && otpSent && challengeSecondsLeft > 0 && (
                  <div className="countdown-pill is-warning mono" aria-live="polite">
                    <Clock size={13} strokeWidth={2} />
                    <span>OTP expires in: {formatCountdown(challengeSecondsLeft)}</span>
                  </div>
                )}
                {banner.explanation && (
                  <div className="alert-explanation">{banner.explanation}</div>
                )}
                <button
                  type="button"
                  className="alert-link"
                  onClick={() => onNavigate('/dashboard')}
                >
                  Inspect in Login Activity &rarr;
                </button>
              </div>
            </div>
          )}

          {otpPending ? (
            !otpSent ? (
              <div className="form-stack">
                {googleToken ? (
                  <div className="google-connected-bar">
                    <span>
                      Gmail connected: <strong className="mono">{googleUser?.email || 'Google'}</strong>
                    </span>
                    <button type="button" onClick={() => void handleDisconnectGoogle()}>
                      Disconnect
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    className="gsi-material-button"
                    onClick={() => void handleConnectGoogle()}
                    disabled={connectingGoogle}
                  >
                    <div className="gsi-material-button-content-wrapper">
                      <div className="gsi-material-button-icon" aria-hidden="true">
                        <svg
                          version="1.1"
                          xmlns="http://www.w3.org/2000/svg"
                          viewBox="0 0 48 48"
                          style={{display: 'block'}}
                        >
                          <path
                            fill="#EA4335"
                            d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                          />
                          <path
                            fill="#4285F4"
                            d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                          />
                          <path
                            fill="#FBBC05"
                            d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                          />
                          <path
                            fill="#34A853"
                            d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                          />
                        </svg>
                      </div>
                      <span>
                        {connectingGoogle ? 'Connecting...' : 'Sign in with Google'}
                      </span>
                    </div>
                  </button>
                )}

                <form onSubmit={requestSendOtpConfirmation} className="form-stack">
                  <div className="field-group">
                    <label htmlFor="otp_email" className="field-label">
                      Gmail Address
                    </label>
                    <input
                      type="email"
                      id="otp_email"
                      name="email"
                      className="text-input mono"
                      value={otpEmail}
                      onChange={(e) => setOtpEmail(e.target.value)}
                      placeholder="you@gmail.com"
                      maxLength={120}
                      required
                    />
                    <span className="challenge-hint">
                      After connecting Google, a confirmation prompt will appear before sending the email.
                    </span>
                  </div>

                  <button
                    type="submit"
                    className="btn btn-primary btn-submit"
                    disabled={sendingOtp || !googleToken}
                  >
                    <Mail size={15} strokeWidth={2} />
                    {sendingOtp ? 'Sending Gmail...' : 'Send OTP via Gmail'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-submit"
                    onClick={() => {
                      resetOtpState();
                      setBanner(null);
                    }}
                  >
                    Cancel &amp; Start Over
                  </button>
                </form>
              </div>
            ) : (
              <>
                <form onSubmit={handleSubmit} className="form-stack">
                  <div className="field-group">
                    <label htmlFor="verification_code" className="field-label">
                      6-Digit Gmail Verification Code
                    </label>
                    <input
                      type="text"
                      id="verification_code"
                      name="verification_code"
                      className="text-input mono"
                      value={verificationCode}
                      onChange={(e) => setVerificationCode(e.target.value)}
                      placeholder="Enter 6-digit code"
                      inputMode="numeric"
                      maxLength={6}
                      required
                      autoFocus
                    />
                    <span className="challenge-hint">
                      Code sent to <strong className="mono">{otpMaskedEmail}</strong> via Gmail.
                    </span>
                  </div>

                  <button
                    type="submit"
                    className="btn btn-primary btn-submit"
                    disabled={submitting}
                  >
                    {submitting ? 'Verifying...' : 'Verify Gmail OTP & Continue'}
                  </button>
                </form>

                <form onSubmit={requestSendOtpConfirmation} className="otp-resend-row">
                  <input
                    type="email"
                    name="email"
                    className="text-input mono otp-phone-inline"
                    value={otpEmail}
                    onChange={(e) => setOtpEmail(e.target.value)}
                    placeholder="you@gmail.com"
                    aria-label="Email address for resending OTP"
                    maxLength={120}
                    required
                  />
                  <button
                    type="submit"
                    className="btn"
                    disabled={sendingOtp || resendSecondsLeft > 0 || !googleToken}
                  >
                    {sendingOtp
                      ? 'Sending...'
                      : resendSecondsLeft > 0
                        ? `Resend (${resendSecondsLeft}s)`
                        : 'Resend Gmail'}
                  </button>
                </form>

                <button
                  type="button"
                  className="btn btn-submit otp-cancel-btn"
                  onClick={() => {
                    resetOtpState();
                    setBanner(null);
                  }}
                >
                  Cancel &amp; Start Over
                </button>
              </>
            )
          ) : (
            <form onSubmit={handleSubmit} className="form-stack" autoComplete="on">
              <div className="field-group">
                <label htmlFor="username" className="field-label">
                  Username
                </label>
                <input
                  type="text"
                  id="username"
                  name="username"
                  className="text-input"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g. Zeyad"
                  required
                  maxLength={50}
                  autoComplete="username"
                  autoFocus
                  disabled={isBlocked}
                />
              </div>

              <div className="field-group">
                <label htmlFor="password" className="field-label">
                  Password
                </label>
                <div className="input-wrap">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    id="password"
                    name="password"
                    className="text-input has-toggle"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter account password"
                    required
                    autoComplete="current-password"
                    disabled={isBlocked}
                  />
                  <button
                    type="button"
                    className="toggle-pw"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? 'Hide' : 'Show'}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                className="btn btn-primary btn-submit"
                disabled={submitting || isBlocked}
              >
                {isBlocked
                  ? `Blocked (${formatCountdown(blockSecondsLeft)})`
                  : submitting
                    ? 'Authenticating...'
                    : 'Authenticate'}
              </button>
            </form>
          )}

          <div className="auth-card-foot">
            <span>
              Protected endpoint <code className="mono">/login</code>
            </span>
            <button type="button" onClick={() => onNavigate('/dashboard')}>
              Open Security Dashboard
            </button>
          </div>
        </section>
      </main>

      {pendingSendEmail && (
        <div className="confirm-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirm-send-title">
          <div className="confirm-dialog">
            <h2 id="confirm-send-title">Send OTP email via Gmail?</h2>
            <p>
              This will send a 6-digit verification code from your connected Gmail account to{' '}
              <strong className="mono">{pendingSendEmail}</strong> with the subject{' '}
              <em>&ldquo;AI Login Monitor - Your OTP Verification Code&rdquo;</em>.
            </p>
            <div className="confirm-actions">
              <button
                type="button"
                className="btn"
                onClick={() => setPendingSendEmail(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void confirmAndSendOtp()}
              >
                Confirm &amp; Send
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
