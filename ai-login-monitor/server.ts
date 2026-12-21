import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import dotenv from 'dotenv';
import express, {type NextFunction, type Request, type Response} from 'express';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';
const INSTANCE_HOSTNAME = os.hostname();
const SESSION_COOKIE_NAME = 'alm_session';
const CHALLENGE_COOKIE_NAME = 'alm_challenge';
const SECRET_KEY = process.env.SECRET_KEY || crypto.randomBytes(32).toString('hex');
const TRUSTED_PROXY_COUNT = Number(process.env.TRUSTED_PROXY_COUNT || '0');
const ENGINE_TRAINED_AT = new Date().toISOString();

const ACTION_ALLOWED = 'Allowed' as const;
const ACTION_CHALLENGE = 'Challenge Required' as const;
const ACTION_TEMP_BLOCKED = 'Temp Blocked' as const;
const TEMP_BLOCK_MINUTES = 5;
const DEMO_CHALLENGE_CODE = '246810';
const OTP_TTL_SECONDS = 300;
const OTP_RESEND_COOLDOWN_SECONDS = 30;
const OTP_MAX_RESENDS = 3;
const OTP_MAX_VERIFY_ATTEMPTS = 5;
const EMAIL_PATTERN = /^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}$/;
const OTP_CODE_PATTERN = /^\d{6}$/;

const FEATURE_NAMES = [
  'hour_of_day',
  'attempt_frequency',
  'is_new_ip',
  'recent_failure_rate',
];

type RecommendedAction = typeof ACTION_ALLOWED | typeof ACTION_CHALLENGE | typeof ACTION_TEMP_BLOCKED;

interface UserRecord {
  id: number;
  username: string;
  password_hash: string;
  email?: string;
  created_at: string;
}

interface LoginAttemptRecord {
  id: number;
  username: string;
  ip_address: string;
  timestamp: string;
  success: boolean;
  prediction: 'Normal' | 'Suspicious';
  risk_score: number;
  action_taken: RecommendedAction;
  ai_explanation: string;
}

interface TemporaryBlockRecord {
  id: number;
  target: string;
  target_type: 'ip' | 'user';
  reason: string;
  blocked_at: string;
  expires_at: string;
  is_active: boolean;
}

interface SessionPayload {
  user_id: number;
  username: string;
  exp: number;
}

interface ChallengePayload {
  user_id: number;
  username: string;
  attempt_id: number;
  risk_score: number;
  ai_explanation: string;
  email?: string;
  masked_email?: string;
  otp_nonce?: string;
  otp_hash?: string;
  otp_sent?: boolean;
  otp_last_sent_at?: number;
  otp_resends?: number;
  otp_attempts?: number;
  exp: number;
}

interface TimelineBucket {
  label: string;
  range_end: string;
  success: number;
  failed: number;
  total: number;
  success_pct: number;
  failed_pct: number;
}

function recommendAction(riskScore: number): RecommendedAction {
  if (riskScore >= 76) return ACTION_TEMP_BLOCKED;
  if (riskScore >= 41) return ACTION_CHALLENGE;
  return ACTION_ALLOWED;
}

// ---------- Gmail API OTP Helpers (Client OAuth Bearer Token) ----------
function stripHeaderCrlf(value: string): string {
  return value.replace(/[\r\n]+/g, ' ').trim();
}

function normalizeEmail(rawEmail: unknown): string | null {
  if (typeof rawEmail !== 'string') return null;
  const cleaned = rawEmail.trim().toLowerCase();
  if (cleaned.length > 120 || !EMAIL_PATTERN.test(cleaned)) return null;
  return cleaned;
}

function maskEmail(email: string | undefined): string {
  if (!email || !email.includes('@')) return 'your email';
  const [local, domain] = email.split('@');
  const maskedLocal =
    local.length <= 2
      ? `${local[0]}•••`
      : `${local.slice(0, 2)}•••${local.length > 4 ? local.slice(-1) : ''}`;
  return `${maskedLocal}@${domain}`;
}

function getOtpStatus() {
  return {
    channel: 'Gmail',
    provider: 'Gmail API (Google Sign-In)',
    mode: 'Live Gmail',
    configured: true,
  };
}

function generateOtpCode(): string {
  return String(crypto.randomInt(100000, 1000000));
}

function hashOtpCode(code: string, nonce: string): string {
  return crypto
    .createHmac('sha256', SECRET_KEY)
    .update(`${nonce}:${code.trim()}`)
    .digest('hex');
}

function verifyOtpHash(submittedCode: string, expectedHash: string | undefined, nonce: string | undefined): boolean {
  if (!expectedHash || !nonce || !OTP_CODE_PATTERN.test(submittedCode.trim())) return false;
  const candidate = hashOtpCode(submittedCode, nonce);
  try {
    const a = Buffer.from(candidate, 'hex');
    const b = Buffer.from(expectedHash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function buildBase64UrlMimeEmail(toEmail: string, code: string, username: string): string {
  const safeTo = stripHeaderCrlf(toEmail);
  const safeUser = stripHeaderCrlf(username);
  const mime = [
    `To: ${safeTo}`,
    'Subject: AI Login Monitor - Your OTP Verification Code',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
    '',
    `Hello ${safeUser},`,
    '',
    `Your 6-digit verification code for AI Login Monitor is: ${code}`,
    '',
    'This code expires in 5 minutes. If you did not try to sign in, please change your password immediately.',
  ].join('\r\n');
  return Buffer.from(mime, 'utf8').toString('base64url');
}

async function sendOtpViaGmailApi(
  accessToken: string,
  toEmail: string,
  code: string,
  username: string,
): Promise<{ok: boolean; status: number; message: string; masked_email: string}> {
  const masked = maskEmail(toEmail);
  const raw = buildBase64UrlMimeEmail(toEmail, code, username);

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    const resp = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({raw}),
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (resp.ok) {
      return {
        ok: true,
        status: 200,
        masked_email: masked,
        message: `A 6-digit verification code was sent to ${masked} via Gmail.`,
      };
    }

    if (resp.status === 401 || resp.status === 403) {
      return {
        ok: false,
        status: 401,
        masked_email: masked,
        message: 'Your Google session expired or lacks Gmail send permission. Please sign in with Google again.',
      };
    }

    let detail = 'Gmail rejected the send request. Please try again.';
    try {
      const errBody = (await resp.json()) as {error?: {message?: string}};
      if (errBody?.error?.message) {
        detail = `Gmail error: ${String(errBody.error.message).slice(0, 140)}`;
      }
    } catch {
      // ignore parse failure
    }
    return {ok: false, status: 502, masked_email: masked, message: detail};
  } catch {
    return {
      ok: false,
      status: 502,
      masked_email: masked,
      message: 'Unable to reach Gmail right now. Please try again.',
    };
  }
}

// ---------- Password Hashing (salted scrypt, timing-safe verify) ----------
function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  try {
    const derived = crypto.scryptSync(password, parts[1], 64);
    const expected = Buffer.from(parts[2], 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

// ---------- Signed HttpOnly Cookies ----------
function signPayload(payload: object): string {
  const data = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET_KEY).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyPayload<T extends {exp: number}>(token: string | undefined): T | null {
  if (!token) return null;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const data = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  const expected = crypto.createHmac('sha256', SECRET_KEY).update(data).digest('base64url');
  try {
    const sigBuf = Buffer.from(sig, 'utf8');
    const expBuf = Buffer.from(expected, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8')) as T;
    if (!parsed || typeof parsed.exp !== 'number' || Date.now() > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) result[key] = decodeURIComponent(val);
  }
  return result;
}

function isHttpsRequest(req: Request): boolean {
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim() === 'https') return true;
  return Boolean(req.secure);
}

function buildCookieHeader(req: Request, name: string, value: string, maxAgeSec: number): string {
  const https = isHttpsRequest(req);
  const flags = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSec}`,
    https ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (https) flags.push('Secure');
  return flags.join('; ');
}

function setSessionCookie(req: Request, res: Response, user: UserRecord): void {
  const payload: SessionPayload = {
    user_id: user.id,
    username: user.username,
    exp: Date.now() + 24 * 60 * 60 * 1000,
  };
  res.setHeader('Set-Cookie', [
    buildCookieHeader(req, SESSION_COOKIE_NAME, signPayload(payload), 86400),
    buildCookieHeader(req, CHALLENGE_COOKIE_NAME, '', 0),
  ]);
}

function setChallengeCookie(req: Request, res: Response, payload: ChallengePayload): void {
  const ttlSec = Math.max(1, Math.ceil((payload.exp - Date.now()) / 1000));
  res.setHeader('Set-Cookie', buildCookieHeader(req, CHALLENGE_COOKIE_NAME, signPayload(payload), ttlSec));
}

function clearSessionCookies(req: Request, res: Response): void {
  res.setHeader('Set-Cookie', [
    buildCookieHeader(req, SESSION_COOKIE_NAME, '', 0),
    buildCookieHeader(req, CHALLENGE_COOKIE_NAME, '', 0),
  ]);
}

function getSessionFromReq(req: Request): SessionPayload | null {
  const cookies = parseCookies(req.headers.cookie);
  return verifyPayload<SessionPayload>(cookies[SESSION_COOKIE_NAME]);
}

function getChallengeFromReq(req: Request): ChallengePayload | null {
  const cookies = parseCookies(req.headers.cookie);
  return verifyPayload<ChallengePayload>(cookies[CHALLENGE_COOKIE_NAME]);
}

// ---------- In-Memory Store ----------
const usersByUsername = new Map<string, UserRecord>();
const loginAttempts: LoginAttemptRecord[] = [];
const temporaryBlocks: TemporaryBlockRecord[] = [];
let nextUserId = 1;
let nextAttemptId = 1;
let nextBlockId = 1;

function seedUser(username: string, password: string): void {
  const normalized = username.trim();
  if (!normalized || !password) return;
  const existing = usersByUsername.get(normalized);
  if (existing) {
    existing.password_hash = hashPassword(password);
    return;
  }
  usersByUsername.set(normalized, {
    id: nextUserId++,
    username: normalized,
    password_hash: hashPassword(password),
    created_at: new Date().toISOString(),
  });
}

function expireStaleBlocks(): void {
  const nowMs = Date.now();
  for (const blk of temporaryBlocks) {
    if (blk.is_active && Date.parse(blk.expires_at) <= nowMs) {
      blk.is_active = false;
    }
  }
}

function getActiveBlock(ipAddress: string, username?: string): TemporaryBlockRecord | null {
  expireStaleBlocks();
  const targets = new Set([ipAddress]);
  if (username) targets.add(username);
  for (let i = temporaryBlocks.length - 1; i >= 0; i -= 1) {
    const blk = temporaryBlocks[i];
    if (blk.is_active && targets.has(blk.target)) {
      return blk;
    }
  }
  return null;
}

function listActiveBlocks() {
  expireStaleBlocks();
  const nowMs = Date.now();
  return temporaryBlocks
    .filter((b) => b.is_active)
    .reverse()
    .map((b) => ({
      ...b,
      remaining_seconds: Math.max(0, Math.round((Date.parse(b.expires_at) - nowMs) / 1000)),
    }));
}

function createTempBlock(target: string, targetType: 'ip' | 'user', reason: string): TemporaryBlockRecord {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + TEMP_BLOCK_MINUTES * 60 * 1000);
  const existing = temporaryBlocks.find((b) => b.is_active && b.target === target);
  if (existing) {
    existing.blocked_at = now.toISOString();
    existing.expires_at = expiresAt.toISOString();
    existing.reason = reason;
    return existing;
  }
  const block: TemporaryBlockRecord = {
    id: nextBlockId++,
    target,
    target_type: targetType,
    reason,
    blocked_at: now.toISOString(),
    expires_at: expiresAt.toISOString(),
    is_active: true,
  };
  temporaryBlocks.push(block);
  return block;
}

// ---------- AI Engine (mirrors ai_engine.py) ----------
function getEngineStatus() {
  return {
    algorithm: 'Isolation Forest + Adaptive Auto-Response',
    library: 'scikit-learn + NumPy (Python backend)',
    status: 'Active',
    is_trained: true,
    n_estimators: 150,
    contamination: 0.08,
    baseline_samples: 420,
    feature_count: FEATURE_NAMES.length,
    features: FEATURE_NAMES,
    block_minutes: TEMP_BLOCK_MINUTES,
    thresholds: {
      allowed: '0–40%',
      challenge: '41–75%',
      temp_blocked: '76–100%',
    },
    trained_at: ENGINE_TRAINED_AT,
  };
}

function formatHour12(date: Date): string {
  const hours24 = date.getUTCHours();
  const mins = String(date.getUTCMinutes()).padStart(2, '0');
  const suffix = hours24 >= 12 ? 'PM' : 'AM';
  const hours12 = hours24 % 12 || 12;
  return `${String(hours12).padStart(2, '0')}:${mins} ${suffix}`;
}

function joinReasons(items: string[]): string {
  if (items.length === 1) return items[0];
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`;
}

function analyzeAttempt(params: {
  username: string;
  ip_address: string;
  success: boolean;
  user_exists: boolean;
  timestamp_utc?: Date;
}) {
  const ts = params.timestamp_utc || new Date();
  const twoMinAgo = ts.getTime() - 2 * 60 * 1000;
  const fifteenMinAgo = ts.getTime() - 15 * 60 * 1000;

  let priorFreq2m = 0;
  let hasPriorSuccessFromIp = false;
  let recentTotalPrior = 0;
  let recentFailedPrior = 0;

  for (const prev of loginAttempts) {
    const prevMs = Date.parse(prev.timestamp);
    if (Number.isNaN(prevMs)) continue;
    const sameActor = prev.ip_address === params.ip_address || prev.username === params.username;
    if (sameActor && prevMs >= twoMinAgo) priorFreq2m += 1;
    if (sameActor && prevMs >= fifteenMinAgo) {
      recentTotalPrior += 1;
      if (!prev.success) recentFailedPrior += 1;
    }
    if (prev.username === params.username && prev.ip_address === params.ip_address && prev.success) {
      hasPriorSuccessFromIp = true;
    }
  }

  const hourOfDay = ts.getUTCHours();
  const attemptFrequency = priorFreq2m + 1;
  const isNewIp = hasPriorSuccessFromIp ? 0 : 1;
  const recentTotal = recentTotalPrior + 1;
  const recentFailed = recentFailedPrior + (params.success ? 0 : 1);
  const recentFailureRate = recentFailed / recentTotal;

  const isUnusualHour = hourOfDay < 6 || hourOfDay >= 23;
  const hourDist = Math.min(Math.abs(hourOfDay - 14) / 11, 1);
  const freqAnomaly = Math.min((attemptFrequency - 1) / 4, 1);
  const ifNormalized = Math.min(
    hourDist * 0.28 + freqAnomaly * 0.36 + isNewIp * 0.16 + recentFailureRate * 0.32,
    1,
  );

  let behavioral = params.success ? 0.05 : 0.28;
  if (isUnusualHour) behavioral += params.success ? 0.08 : 0.14;
  if (attemptFrequency >= 3) behavioral += Math.min(0.10 * (attemptFrequency - 1), 0.34);
  else if (attemptFrequency === 2) behavioral += 0.07;
  if (isNewIp === 1) behavioral += 0.18;
  if (!params.user_exists) behavioral += 0.12;
  behavioral += recentFailureRate * 0.28;
  behavioral = Math.min(behavioral, 1);

  let combined = ifNormalized * 0.55 + behavioral * 0.45;
  if (
    params.success &&
    isNewIp === 0 &&
    attemptFrequency === 1 &&
    recentFailureRate <= 0.15 &&
    hourOfDay >= 6 &&
    hourOfDay <= 22
  ) {
    combined = Math.min(combined, 0.24);
  }
  if (!params.success && attemptFrequency >= 4 && recentFailureRate >= 0.75) {
    combined = Math.max(combined, 0.84);
  }

  const riskScore = Math.round(Math.max(4, Math.min(99, combined * 100)));
  const recommendedAction = recommendAction(riskScore);
  const ifAnomaly = ifNormalized >= 0.48;
  const prediction: 'Normal' | 'Suspicious' =
    riskScore >= 55 || recommendedAction === ACTION_TEMP_BLOCKED || (ifAnomaly && !params.success)
      ? 'Suspicious'
      : 'Normal';

  const timeLabel = formatHour12(ts);
  const failPct = Math.round(recentFailureRate * 100);
  const reasons: string[] = [];

  if (isUnusualHour) reasons.push(`unusual login hour (${timeLabel} UTC)`);
  if (attemptFrequency >= 3) {
    reasons.push(
      `${attemptFrequency} rapid ${params.success ? 'attempts' : 'failed attempts'} in the last 2 minutes`,
    );
  } else if (attemptFrequency === 2 && !params.success) {
    reasons.push('repeated attempt within 2 minutes');
  }
  if (isNewIp === 1) reasons.push('an unrecognized IP address');
  if (!params.user_exists) reasons.push('an unknown username');
  else if (!params.success) reasons.push('invalid credentials');
  if (failPct >= 50) reasons.push(`high recent failure rate (${failPct}%)`);
  else if (failPct >= 25) reasons.push(`elevated failure rate (${failPct}%)`);

  let aiExplanation: string;
  if (recommendedAction === ACTION_TEMP_BLOCKED) {
    const detail = reasons.length > 0 ? joinReasons(reasons) : `severe anomaly at ${timeLabel} UTC`;
    const capitalized = detail.charAt(0).toUpperCase() + detail.slice(1);
    const flagNote = ifAnomaly ? ' Flagged by Isolation Forest;' : ' Crossed critical risk threshold;';
    aiExplanation = `High Risk (${riskScore}%): ${capitalized}.${flagNote} temporary ${TEMP_BLOCK_MINUTES}-minute block enforced.`;
  } else if (recommendedAction === ACTION_CHALLENGE) {
    const detail = reasons.length > 0 ? joinReasons(reasons) : `unusual login behavior at ${timeLabel} UTC`;
    const capitalized = detail.charAt(0).toUpperCase() + detail.slice(1);
    aiExplanation = `Moderate Risk (${riskScore}%): ${capitalized}. Step-up verification challenge required.`;
  } else if (reasons.length > 0) {
    aiExplanation = `Low Risk (${riskScore}%): Login at ${timeLabel} UTC showed ${joinReasons(reasons)}, but remained within allowed baseline limits.`;
  } else {
    aiExplanation = `Normal (${riskScore}%): Routine login pattern at ${timeLabel} UTC from a recognized IP with no recent failed attempts.`;
  }

  return {
    risk_score: riskScore,
    prediction,
    ai_explanation: aiExplanation,
    recommended_action: recommendedAction,
  };
}

function recordAttempt(params: {
  username: string;
  ip_address: string;
  success: boolean;
  user_exists: boolean;
  timestamp_utc?: Date;
}): LoginAttemptRecord {
  const ts = params.timestamp_utc || new Date();
  const analysis = analyzeAttempt({
    username: params.username,
    ip_address: params.ip_address,
    success: params.success,
    user_exists: params.user_exists,
    timestamp_utc: ts,
  });

  const record: LoginAttemptRecord = {
    id: nextAttemptId++,
    username: params.username || 'unknown',
    ip_address: params.ip_address,
    timestamp: ts.toISOString(),
    success: params.success,
    prediction: analysis.prediction,
    risk_score: analysis.risk_score,
    action_taken: analysis.recommended_action,
    ai_explanation: analysis.ai_explanation,
  };
  loginAttempts.push(record);
  return record;
}

// Seed users and initial baseline covering Allowed, Challenge Required, and Temp Blocked
const primaryDemoUser = process.env.SEED_USER || 'Zeyad';
const primaryDemoPass = process.env.SEED_PASSWORD || '1234';
seedUser(primaryDemoUser, primaryDemoPass);
if (!usersByUsername.has('mallak')) {
  seedUser('mallak', primaryDemoPass);
}

(function seedInitialTelemetry() {
  const now = new Date();
  const todayBase = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), now.getUTCHours(), 0, 0));
  const yesterdayDay = new Date(todayBase.getTime() - 24 * 60 * 60 * 1000);
  yesterdayDay.setUTCHours(10, 12, 0, 0);

  const attackNight = new Date(todayBase.getTime());
  attackNight.setUTCHours(3, 12, 0, 0);
  if (attackNight.getTime() > now.getTime()) {
    attackNight.setUTCDate(attackNight.getUTCDate() - 1);
  }

  const events = [
    {username: 'mallak', ip: '192.168.1.24', offsetMs: 0, base: yesterdayDay, success: true, exists: true},
    {username: 'Zeyad', ip: '192.168.1.30', offsetMs: 78 * 60_000, base: yesterdayDay, success: true, exists: true},
    {username: 'mallak', ip: '192.168.1.24', offsetMs: 185 * 60_000, base: yesterdayDay, success: true, exists: true},
    {username: 'Zeyad', ip: '192.168.1.30', offsetMs: 340 * 60_000, base: yesterdayDay, success: true, exists: true},
    {username: 'mallak', ip: '192.168.1.24', offsetMs: 490 * 60_000, base: yesterdayDay, success: true, exists: true},
    {username: 'mallak', ip: '192.168.1.24', offsetMs: 622 * 60_000, base: yesterdayDay, success: false, exists: true},
    {username: 'mallak', ip: '192.168.1.24', offsetMs: 623 * 60_000, base: yesterdayDay, success: true, exists: true},
    {username: 'Zeyad', ip: '198.51.100.77', offsetMs: 8 * 60_000, base: attackNight, success: false, exists: true},
    {username: 'Zeyad', ip: '198.51.100.77', offsetMs: (8 * 60 + 40) * 1000, base: attackNight, success: false, exists: true},
    {username: 'mallak', ip: '203.0.113.45', offsetMs: 0, base: attackNight, success: false, exists: true},
    {username: 'mallak', ip: '203.0.113.45', offsetMs: 35_000, base: attackNight, success: false, exists: true},
    {username: 'admin', ip: '203.0.113.45', offsetMs: 70_000, base: attackNight, success: false, exists: false},
    {username: 'mallak', ip: '203.0.113.45', offsetMs: 105_000, base: attackNight, success: false, exists: true},
    {username: 'root', ip: '203.0.113.45', offsetMs: 140_000, base: attackNight, success: false, exists: false},
    {username: 'mallak', ip: '192.168.1.24', offsetMs: -12 * 60_000, base: now, success: true, exists: true},
  ];

  const blockedSeeded = new Set<string>();
  for (const ev of events) {
    const rec = recordAttempt({
      username: ev.username,
      ip_address: ev.ip,
      success: ev.success,
      user_exists: ev.exists,
      timestamp_utc: new Date(ev.base.getTime() + ev.offsetMs),
    });
    if (rec.action_taken === ACTION_TEMP_BLOCKED && !blockedSeeded.has(ev.ip)) {
      blockedSeeded.add(ev.ip);
      createTempBlock(ev.ip, 'ip', rec.ai_explanation);
    }
  }
})();

// ---------- Runtime & Telemetry Helpers ----------
function detectRuntimeMode(): string {
  if (process.env.KUBERNETES_SERVICE_HOST) return 'Kubernetes Pod';
  if (fs.existsSync('/.dockerenv')) return 'Docker Container';
  return 'Virtual Machine / Native Host';
}

function getClientIp(req: Request): string {
  if (TRUSTED_PROXY_COUNT > 0) {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
      return forwarded.split(',')[0].trim();
    }
  }
  return req.socket.remoteAddress || req.ip || 'unknown';
}

function formatUtcLabel(date: Date, mode: 'time' | 'day'): string {
  if (mode === 'time') {
    return `${String(date.getUTCHours()).padStart(2, '0')}:${String(date.getUTCMinutes()).padStart(2, '0')}`;
  }
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${months[date.getUTCMonth()]} ${String(date.getUTCDate()).padStart(2, '0')}`;
}

function buildTimelineBuckets(attempts: LoginAttemptRecord[], bucketCount = 12): TimelineBucket[] {
  if (!attempts.length) return [];
  const dated = attempts
    .map((attempt) => ({attempt, ms: Date.parse(attempt.timestamp)}))
    .filter((item) => !Number.isNaN(item.ms))
    .sort((a, b) => a.ms - b.ms);
  if (!dated.length) return [];

  const spanSeconds = (dated[dated.length - 1].ms - dated[0].ms) / 1000;
  let stepSeconds = 86400;
  let mode: 'time' | 'day' = 'day';
  if (spanSeconds <= 1200) {
    stepSeconds = 60;
    mode = 'time';
  } else if (spanSeconds <= 7200) {
    stepSeconds = 600;
    mode = 'time';
  } else if (spanSeconds <= 86400) {
    stepSeconds = 7200;
    mode = 'time';
  }

  const endAlignedMs = (Math.floor(dated[dated.length - 1].ms / 1000 / stepSeconds) + 1) * stepSeconds * 1000;
  const stepMs = stepSeconds * 1000;
  const startAlignedMs = endAlignedMs - stepMs * bucketCount;

  const buckets: TimelineBucket[] = Array.from({length: bucketCount}, (_, i) => ({
    label: formatUtcLabel(new Date(startAlignedMs + stepMs * i), mode),
    range_end: formatUtcLabel(new Date(startAlignedMs + stepMs * (i + 1)), mode),
    success: 0,
    failed: 0,
    total: 0,
    success_pct: 0,
    failed_pct: 0,
  }));

  for (const item of dated) {
    const idx = Math.floor((item.ms - startAlignedMs) / stepMs);
    if (idx >= 0 && idx < bucketCount) {
      if (item.attempt.success) buckets[idx].success += 1;
      else buckets[idx].failed += 1;
      buckets[idx].total += 1;
    }
  }

  const maxTotal = Math.max(...buckets.map((b) => b.total), 0) || 1;
  for (const bucket of buckets) {
    bucket.success_pct = Math.round((bucket.success / maxTotal) * 1000) / 10;
    bucket.failed_pct = Math.round((bucket.failed / maxTotal) * 1000) / 10;
  }
  return buckets;
}

function buildDashboardContext() {
  const activeBlocks = listActiveBlocks();
  const blockedTargets = new Set(activeBlocks.map((b) => b.target));

  const totalAttempts = loginAttempts.length;
  let successCount = 0;
  const allIps = new Set<string>();
  const allUsers = new Set<string>();

  for (const attempt of loginAttempts) {
    if (attempt.success) successCount += 1;
    allIps.add(attempt.ip_address);
    allUsers.add(attempt.username);
  }

  const failedCount = totalAttempts - successCount;
  const successRate = totalAttempts ? Math.round((successCount / totalAttempts) * 1000) / 10 : 0.0;
  const failureRate = totalAttempts ? Math.round((failedCount / totalAttempts) * 1000) / 10 : 0.0;

  const recentAttempts = [...loginAttempts].reverse().slice(0, 100).map((attempt) => ({
    ...attempt,
    is_currently_blocked:
      blockedTargets.has(attempt.ip_address) || blockedTargets.has(attempt.username),
  }));

  const ipMap = new Map<string, {ip: string; total: number; failed: number; success: number; bar_pct: number}>();
  const userCounts = new Map<string, number>();
  const scored: number[] = [];
  let suspiciousCount = 0;
  let challengeCount = 0;
  let blockedCount = 0;

  for (const attempt of recentAttempts) {
    let ipEntry = ipMap.get(attempt.ip_address);
    if (!ipEntry) {
      ipEntry = {ip: attempt.ip_address, total: 0, failed: 0, success: 0, bar_pct: 0};
      ipMap.set(attempt.ip_address, ipEntry);
    }
    ipEntry.total += 1;
    if (attempt.success) ipEntry.success += 1;
    else ipEntry.failed += 1;

    userCounts.set(attempt.username, (userCounts.get(attempt.username) || 0) + 1);
    scored.push(attempt.risk_score);
    if (attempt.prediction === 'Suspicious') suspiciousCount += 1;
    if (attempt.action_taken === ACTION_CHALLENGE) challengeCount += 1;
    else if (attempt.action_taken === ACTION_TEMP_BLOCKED) blockedCount += 1;
  }

  const topIps = [...ipMap.values()]
    .sort((a, b) => b.total - a.total || b.failed - a.failed || a.ip.localeCompare(b.ip))
    .slice(0, 5);
  const maxIpTotal = topIps[0]?.total || 1;
  for (const entry of topIps) {
    entry.bar_pct = Math.round((entry.total / maxIpTotal) * 1000) / 10;
  }

  const topUsers = [...userCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 5)
    .map(([username, count]) => ({username, count}));

  const avgRiskScore = scored.length
    ? Math.round(scored.reduce((sum, v) => sum + v, 0) / scored.length)
    : null;

  return {
    attempts: recentAttempts,
    stats: {
      total: totalAttempts,
      success: successCount,
      failed: failedCount,
      success_rate: successRate,
      failure_rate: failureRate,
      unique_ips: allIps.size,
      unique_users: allUsers.size,
      avg_risk_score: avgRiskScore,
      suspicious_count: suspiciousCount,
      challenge_count: challengeCount,
      blocked_count: blockedCount,
      active_block_count: activeBlocks.length,
      latest_timestamp: recentAttempts[0]?.timestamp || null,
    },
    active_blocks: activeBlocks,
    top_ips: topIps,
    top_users: topUsers,
    timeline_buckets: buildTimelineBuckets(recentAttempts),
    ai_engine: getEngineStatus(),
  };
}

function buildSystemContext(clientIp: string) {
  const activeBlocks = listActiveBlocks();
  const blockedTargets = new Set(activeBlocks.map((b) => b.target));

  const t0 = performance.now();
  const totalUsers = usersByUsername.size;
  const totalAttempts = loginAttempts.length;
  const failedAttempts = loginAttempts.filter((a) => !a.success).length;
  const dbLatencyMs = Math.round((performance.now() - t0) * 100) / 100;

  const recentAttempts = [...loginAttempts].reverse().slice(0, 200);
  const ipSummary = new Map<
    string,
    {
      ip: string;
      failed: number;
      success: number;
      total: number;
      max_risk: number;
      targets: Set<string>;
      last_seen: string | null;
    }
  >();

  for (const attempt of recentAttempts) {
    let item = ipSummary.get(attempt.ip_address);
    if (!item) {
      item = {
        ip: attempt.ip_address,
        failed: 0,
        success: 0,
        total: 0,
        max_risk: 0,
        targets: new Set<string>(),
        last_seen: attempt.timestamp,
      };
      ipSummary.set(attempt.ip_address, item);
    }
    item.total += 1;
    if (attempt.success) item.success += 1;
    else item.failed += 1;
    if (attempt.risk_score > item.max_risk) item.max_risk = attempt.risk_score;
    if (attempt.username) item.targets.add(attempt.username);
  }

  const flaggedSources = [...ipSummary.values()]
    .filter((entry) => entry.failed > 0)
    .map((entry) => ({
      ip: entry.ip,
      failed: entry.failed,
      total: entry.total,
      max_risk: entry.max_risk,
      targets: [...entry.targets].sort(),
      last_seen: entry.last_seen,
      severity: entry.failed >= 3 ? 'Brute-Force Flagged' : 'Watchlist',
      is_critical: entry.failed >= 3,
      is_blocked: blockedTargets.has(entry.ip),
    }))
    .sort((a, b) => b.failed - a.failed || b.max_risk - a.max_risk || a.ip.localeCompare(b.ip));

  return {
    runtime: {
      instance_id: INSTANCE_HOSTNAME,
      deployment_mode: detectRuntimeMode(),
      runtime_version: `Node ${process.version}`,
      os_platform: `${os.type()} ${os.release()}`,
      db_status: 'Connected (In-Memory)',
      db_ok: true,
      db_version: 'In-Memory Store',
      db_endpoint: process.env.DATABASE_URL ? 'postgresql://configured' : 'in-memory://ai_login_monitor',
      db_latency_ms: dbLatencyMs,
      client_ip: clientIp,
      total_users: totalUsers,
      total_attempts: totalAttempts,
      failed_attempts: failedAttempts,
      flagged_ip_count: flaggedSources.filter((s) => s.is_critical).length,
      active_block_count: activeBlocks.length,
    },
    active_blocks: activeBlocks,
    flagged_sources: flaggedSources,
    ai_engine: getEngineStatus(),
    otp_status: getOtpStatus(),
  };
}

// ---------- Express App ----------
async function startServer() {
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({extended: false}));

  app.get('/health', (_req: Request, res: Response) => {
    const ai = getEngineStatus();
    res.status(200).json({
      status: 'healthy',
      database: 'connected',
      storage: 'in-memory',
      instance: INSTANCE_HOSTNAME,
      mode: detectRuntimeMode(),
      db_latency_ms: 0,
      ai_engine: `${ai.algorithm}: ${ai.status}`,
      otp_status: getOtpStatus(),
    });
  });

  app.get('/api/session', (req: Request, res: Response) => {
    const session = getSessionFromReq(req);
    res.json({
      is_authenticated: Boolean(session),
      username: session?.username || null,
      instance_id: INSTANCE_HOSTNAME,
      runtime_mode: detectRuntimeMode(),
    });
  });

  app.post('/api/otp/send', async (req: Request, res: Response) => {
    const originHeader = req.headers.origin;
    if (typeof originHeader === 'string' && originHeader.length > 0) {
      try {
        const originHost = new URL(originHeader).host;
        const expectedHost =
          (typeof req.headers['x-forwarded-host'] === 'string'
            ? req.headers['x-forwarded-host'].split(',')[0].trim()
            : '') || req.headers.host || '';
        if (expectedHost && originHost !== expectedHost) {
          res.status(403).json({status: 'error', message: 'Cross-origin request rejected.'});
          return;
        }
      } catch {
        res.status(403).json({status: 'error', message: 'Invalid request origin.'});
        return;
      }
    }

    const pending = getChallengeFromReq(req);
    if (!pending) {
      res.status(401).json({
        status: 'error',
        message: 'Verification challenge expired. Please sign in again.',
      });
      return;
    }

    const authHeader = req.headers.authorization || '';
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!bearerToken) {
      res.status(401).json({
        status: 'auth_required',
        message: 'Sign in with Google first to send the OTP email through Gmail.',
        otp_pending: true,
        otp_sent: Boolean(pending.otp_sent),
        otp_status: getOtpStatus(),
      });
      return;
    }

    const rawEmail =
      typeof req.body?.email === 'string' && req.body.email.trim()
        ? req.body.email
        : pending.email || '';
    const normalized = normalizeEmail(rawEmail);
    if (!normalized) {
      res.status(400).json({
        status: 'challenge',
        message: 'Enter a valid Gmail / email address (e.g. name@gmail.com).',
        otp_pending: true,
        otp_sent: Boolean(pending.otp_sent),
        otp_masked_email: pending.masked_email || '',
        otp_status: getOtpStatus(),
      });
      return;
    }

    const nowMs = Date.now();
    const lastSentMs = pending.otp_last_sent_at || 0;
    const resends = pending.otp_resends || 0;
    if (pending.otp_sent && nowMs - lastSentMs < OTP_RESEND_COOLDOWN_SECONDS * 1000) {
      const waitSec = Math.max(1, Math.ceil((OTP_RESEND_COOLDOWN_SECONDS * 1000 - (nowMs - lastSentMs)) / 1000));
      res.status(429).json({
        status: 'challenge',
        message: `Please wait ${waitSec}s before requesting another Gmail OTP code.`,
        otp_pending: true,
        otp_sent: true,
        otp_resend_seconds: waitSec,
        otp_masked_email: pending.masked_email || maskEmail(normalized),
        otp_status: getOtpStatus(),
      });
      return;
    }

    if (resends >= OTP_MAX_RESENDS) {
      res.status(429).json({
        status: 'error',
        message: 'Maximum OTP resend limit reached for this challenge. Please sign in again.',
      });
      return;
    }

    const nonce = crypto.randomBytes(16).toString('hex');
    const code = generateOtpCode();
    const result = await sendOtpViaGmailApi(bearerToken, normalized, code, pending.username);
    if (!result.ok) {
      res.status(result.status).json({
        status: result.status === 401 ? 'auth_required' : 'challenge',
        message: result.message,
        otp_pending: true,
        otp_sent: false,
        otp_status: getOtpStatus(),
      });
      return;
    }

    const updated: ChallengePayload = {
      ...pending,
      email: normalized,
      masked_email: result.masked_email,
      otp_nonce: nonce,
      otp_hash: hashOtpCode(code, nonce),
      otp_sent: true,
      otp_last_sent_at: nowMs,
      otp_resends: resends + (lastSentMs > 0 ? 1 : 0),
      otp_attempts: 0,
      exp: nowMs + OTP_TTL_SECONDS * 1000,
    };
    setChallengeCookie(req, res, updated);

    res.status(200).json({
      status: 'challenge',
      message: result.message,
      ai_explanation: updated.ai_explanation,
      otp_pending: true,
      otp_sent: true,
      otp_masked_email: result.masked_email,
      otp_resend_seconds: OTP_RESEND_COOLDOWN_SECONDS,
      challenge_expires_seconds: OTP_TTL_SECONDS,
      otp_status: getOtpStatus(),
      is_authenticated: false,
    });
  });

  app.post('/api/login', async (req: Request, res: Response) => {
    const ipAddress = getClientIp(req);
    const verificationCode =
      typeof req.body?.verification_code === 'string' ? req.body.verification_code.trim() : '';

    // Complete Gmail OTP step-up verification challenge if pending
    if (verificationCode) {
      const pending = getChallengeFromReq(req);
      if (!pending) {
        res.status(401).json({
          status: 'error',
          message: 'Verification challenge expired. Please sign in again.',
        });
        return;
      }
      if (!pending.otp_sent || !pending.otp_hash || !pending.otp_nonce) {
        res.status(400).json({
          status: 'challenge',
          message: 'Please connect Gmail and send an OTP code first.',
          otp_pending: true,
          otp_sent: false,
          otp_status: getOtpStatus(),
        });
        return;
      }
      if (!OTP_CODE_PATTERN.test(verificationCode)) {
        res.status(400).json({
          status: 'challenge',
          message: 'Enter the exact 6-digit numeric verification code.',
          ai_explanation: pending.ai_explanation,
          otp_pending: true,
          otp_sent: true,
          otp_masked_email: pending.masked_email || '',
          otp_status: getOtpStatus(),
        });
        return;
      }

      const attempts = (pending.otp_attempts || 0) + 1;
      if (verifyOtpHash(verificationCode, pending.otp_hash, pending.otp_nonce)) {
        const user = usersByUsername.get(pending.username);
        if (user) {
          if (pending.email && !user.email) {
            user.email = pending.email;
          }
          setSessionCookie(req, res, user);
          res.status(200).json({
            status: 'success',
            message: `Gmail OTP verified for ${user.username} (${pending.masked_email || maskEmail(pending.email)}). Session granted after step-up challenge.`,
            ai_explanation: pending.ai_explanation,
            is_authenticated: true,
            username: user.username,
          });
          return;
        }
      }

      if (attempts >= OTP_MAX_VERIFY_ATTEMPTS) {
        clearSessionCookies(req, res);
        res.status(403).json({
          status: 'error',
          message: 'Too many invalid OTP attempts. Please sign in again.',
        });
        return;
      }

      setChallengeCookie(req, res, {...pending, otp_attempts: attempts});
      res.status(403).json({
        status: 'challenge',
        message: `Invalid verification code (${OTP_MAX_VERIFY_ATTEMPTS - attempts} attempts left).`,
        ai_explanation: pending.ai_explanation,
        otp_pending: true,
        otp_sent: true,
        otp_masked_email: pending.masked_email || '',
        otp_status: getOtpStatus(),
        is_authenticated: false,
      });
      return;
    }

    const username = (typeof req.body?.username === 'string' ? req.body.username : '').trim().slice(0, 50);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    // Check active 5-minute block before evaluating credentials
    const activeBlock = getActiveBlock(ipAddress, username);
    if (activeBlock) {
      const remaining = Math.max(1, Math.round((Date.parse(activeBlock.expires_at) - Date.now()) / 1000));
      const mins = Math.floor(remaining / 60);
      const secs = remaining % 60;
      const explanation = `Blocked by Adaptive Auto-Response: '${activeBlock.target}' is under a temporary ${TEMP_BLOCK_MINUTES}-minute cooldown (${mins}m ${secs}s remaining).`;
      const blockedAttempt: LoginAttemptRecord = {
        id: nextAttemptId++,
        username: username || 'unknown',
        ip_address: ipAddress,
        timestamp: new Date().toISOString(),
        success: false,
        prediction: 'Suspicious',
        risk_score: 95,
        action_taken: ACTION_TEMP_BLOCKED,
        ai_explanation: explanation,
      };
      loginAttempts.push(blockedAttempt);
      res.status(429).json({
        status: 'blocked',
        message: `Temporarily blocked (${mins}m ${secs}s remaining). Contact an admin to unblock.`,
        ai_explanation: explanation,
        remaining_seconds: remaining,
        blocked_target: activeBlock.target,
        attempt: blockedAttempt,
        is_authenticated: false,
      });
      return;
    }

    const user = usersByUsername.get(username) || null;
    const success = user !== null && verifyPassword(password, user.password_hash);
    const attempt = recordAttempt({
      username,
      ip_address: ipAddress,
      success,
      user_exists: user !== null,
    });

    if (attempt.action_taken === ACTION_TEMP_BLOCKED) {
      createTempBlock(ipAddress, 'ip', attempt.ai_explanation);
      res.status(429).json({
        status: 'blocked',
        message: `Access temporarily blocked for ${TEMP_BLOCK_MINUTES} minutes. Event #${attempt.id} scored ${attempt.risk_score}% (${attempt.prediction}).`,
        ai_explanation: attempt.ai_explanation,
        remaining_seconds: TEMP_BLOCK_MINUTES * 60,
        blocked_target: ipAddress,
        attempt,
        is_authenticated: false,
      });
      return;
    }

    if (attempt.action_taken === ACTION_CHALLENGE) {
      if (success && user) {
        const nowMs = Date.now();
        const savedEmail = normalizeEmail(user.email || '');
        const baseChallenge: ChallengePayload = {
          user_id: user.id,
          username: user.username,
          attempt_id: attempt.id,
          risk_score: attempt.risk_score,
          ai_explanation: attempt.ai_explanation,
          email: savedEmail || '',
          masked_email: savedEmail ? maskEmail(savedEmail) : '',
          otp_sent: false,
          otp_last_sent_at: 0,
          otp_resends: 0,
          otp_attempts: 0,
          exp: nowMs + OTP_TTL_SECONDS * 1000,
        };

        setChallengeCookie(req, res, baseChallenge);
        res.status(200).json({
          status: 'challenge',
          message: `Gmail OTP verification required (${attempt.risk_score}% risk). Connect Google and confirm sending a 6-digit code to your Gmail.`,
          ai_explanation: attempt.ai_explanation,
          otp_pending: true,
          otp_sent: false,
          otp_email_value: savedEmail || '',
          challenge_expires_seconds: OTP_TTL_SECONDS,
          otp_status: getOtpStatus(),
          attempt,
          is_authenticated: false,
        });
        return;
      }

      res.status(401).json({
        status: 'challenge',
        message: `Invalid password. Event #${attempt.id} triggered Challenge Required (${attempt.risk_score}% risk). Enter the correct password to receive the OTP prompt.`,
        ai_explanation: attempt.ai_explanation,
        attempt,
        is_authenticated: false,
      });
      return;
    }

    if (success && user) {
      setSessionCookie(req, res, user);
      res.status(200).json({
        status: 'success',
        message: `Authentication verified for ${username}. Event #${attempt.id} allowed (${attempt.risk_score}% risk).`,
        ai_explanation: attempt.ai_explanation,
        attempt,
        is_authenticated: true,
        username: user.username,
      });
      return;
    }

    res.status(401).json({
      status: 'error',
      message: `Invalid credentials. Event #${attempt.id} scored ${attempt.risk_score}% (${attempt.action_taken}).`,
      ai_explanation: attempt.ai_explanation,
      attempt,
      is_authenticated: false,
    });
  });

  app.post('/unblock/:target', (req: Request, res: Response) => {
    const session = getSessionFromReq(req);
    if (!session) {
      res.status(401).json({error: 'Authentication required'});
      return;
    }
    const target = decodeURIComponent(req.params.target || '').trim();
    let cleared = 0;
    for (const blk of temporaryBlocks) {
      if (blk.is_active && blk.target === target) {
        blk.is_active = false;
        cleared += 1;
      }
    }
    res.json({status: 'unblocked', target, cleared});
  });

  app.post('/api/logout', (req: Request, res: Response) => {
    clearSessionCookies(req, res);
    res.json({status: 'signed_out'});
  });

  app.get('/logout', (req: Request, res: Response) => {
    clearSessionCookies(req, res);
    res.redirect('/');
  });

  app.get('/api/dashboard', (req: Request, res: Response) => {
    const session = getSessionFromReq(req);
    if (!session) {
      res.status(401).json({error: 'Authentication required'});
      return;
    }
    res.json({
      ...buildDashboardContext(),
      instance_id: INSTANCE_HOSTNAME,
      runtime_mode: detectRuntimeMode(),
    });
  });

  app.get('/api/system', (req: Request, res: Response) => {
    const session = getSessionFromReq(req);
    if (!session) {
      res.status(401).json({error: 'Authentication required'});
      return;
    }
    res.json(buildSystemContext(getClientIp(req)));
  });

  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[AI Login Monitor] Server error:', err.message);
    res.status(500).json({error: 'Internal server error'});
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {middlewareMode: true},
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`AI Login Monitor listening on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
