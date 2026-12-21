export interface SessionInfo {
  is_authenticated: boolean;
  username: string | null;
  instance_id: string;
  runtime_mode: string;
}

export interface AiEngineStatus {
  algorithm: string;
  library: string;
  status: string;
  is_trained: boolean;
  n_estimators: number;
  contamination: number;
  baseline_samples: number;
  feature_count: number;
  features: string[];
  block_minutes: number;
  thresholds: {
    allowed: string;
    challenge: string;
    temp_blocked: string;
  };
  trained_at: string | null;
}

export interface ActiveBlock {
  id: number;
  target: string;
  target_type: 'ip' | 'user';
  reason: string;
  blocked_at: string;
  expires_at: string;
  remaining_seconds: number;
}

export interface LoginAttempt {
  id: number;
  username: string;
  ip_address: string;
  timestamp: string;
  success: boolean;
  prediction: 'Normal' | 'Suspicious' | string;
  risk_score: number;
  action_taken: 'Allowed' | 'Challenge Required' | 'Temp Blocked' | string;
  ai_explanation: string;
  is_currently_blocked?: boolean;
}

export interface TimelineBucket {
  label: string;
  range_end: string;
  success: number;
  failed: number;
  total: number;
  success_pct: number;
  failed_pct: number;
}

export interface TopIp {
  ip: string;
  total: number;
  failed: number;
  success: number;
  bar_pct: number;
}

export interface TopUser {
  username: string;
  count: number;
}

export interface DashboardStats {
  total: number;
  success: number;
  failed: number;
  success_rate: number;
  failure_rate: number;
  unique_ips: number;
  unique_users: number;
  avg_risk_score: number | null;
  suspicious_count: number;
  challenge_count: number;
  blocked_count: number;
  active_block_count: number;
  latest_timestamp: string | null;
}

export interface DashboardData {
  attempts: LoginAttempt[];
  stats: DashboardStats;
  active_blocks: ActiveBlock[];
  top_ips: TopIp[];
  top_users: TopUser[];
  timeline_buckets: TimelineBucket[];
  ai_engine: AiEngineStatus;
  instance_id: string;
  runtime_mode: string;
}

export interface FlaggedSource {
  ip: string;
  failed: number;
  total: number;
  max_risk: number;
  targets: string[];
  last_seen: string | null;
  severity: string;
  is_critical: boolean;
  is_blocked: boolean;
}

export interface SystemRuntime {
  instance_id: string;
  deployment_mode: string;
  runtime_version: string;
  os_platform: string;
  db_status: string;
  db_ok: boolean;
  db_version: string;
  db_endpoint: string;
  db_latency_ms: number;
  client_ip: string;
  total_users: number;
  total_attempts: number;
  failed_attempts: number;
  flagged_ip_count: number;
  active_block_count: number;
}

export interface OtpStatus {
  channel: string;
  provider: string;
  mode: string;
  configured: boolean;
}

export interface SystemData {
  runtime: SystemRuntime;
  active_blocks: ActiveBlock[];
  flagged_sources: FlaggedSource[];
  ai_engine: AiEngineStatus;
  otp_status?: OtpStatus;
}
