"""
Lightweight, explainable anomaly detection & adaptive auto-response engine
for AI-Powered Login Monitor.

Uses scikit-learn's IsolationForest trained automatically at startup on synthetic
normal login baselines so it works immediately with zero external datasets.

Behavioral features extracted for every login attempt:
    1. hour_of_day         (0-23 UTC)
    2. attempt_frequency   (attempts by same user/IP in the last 2 minutes)
    3. is_new_ip           (1 if IP has no prior successful login for user, else 0)
    4. recent_failure_rate (ratio of failed attempts to total recent attempts, 0.0-1.0)

Adaptive Auto-Response thresholds:
    - 0-40  : "Allowed"
    - 41-75 : "Challenge Required" (simulated step-up verification prompt)
    - 76-100: "Temp Blocked" (automatic 5-minute cooldown block)
"""

from datetime import datetime, timezone
import threading
import numpy as np
from sklearn.ensemble import IsolationForest

FEATURE_NAMES = (
    "hour_of_day",
    "attempt_frequency",
    "is_new_ip",
    "recent_failure_rate",
)

ACTION_ALLOWED = "Allowed"
ACTION_CHALLENGE = "Challenge Required"
ACTION_TEMP_BLOCKED = "Temp Blocked"

TEMP_BLOCK_MINUTES = 5
DEMO_CHALLENGE_CODE = "246810"


def recommend_action(risk_score):
    """Map a 0-100 integer risk score to its adaptive auto-response action."""
    score = int(risk_score)
    if score >= 76:
        return ACTION_TEMP_BLOCKED
    if score >= 41:
        return ACTION_CHALLENGE
    return ACTION_ALLOWED


def _format_hour_12(dt_utc):
    """Return a readable UTC clock string such as '03:15 AM'."""
    return dt_utc.strftime("%I:%M %p")


class LoginAnomalyEngine:
    """Thread-safe Isolation Forest detector with explanations and auto-response."""

    def __init__(self, n_estimators=150, contamination=0.08, random_state=42):
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.model = None
        self.baseline_samples = 0
        self.trained_at = None
        self._lock = threading.Lock()
        self._score_min = -0.25
        self._score_max = 0.20

    def _generate_normal_baseline(self, count=420):
        """Generate realistic normal login patterns for cold-start model training."""
        rng = np.random.default_rng(self.random_state)

        normal_hours = rng.normal(loc=14.0, scale=3.6, size=count)
        normal_hours = np.clip(np.round(normal_hours), 0, 23)

        attempt_freq = rng.choice([1, 1, 1, 1, 2, 2], size=count).astype(float)
        is_new_ip = rng.choice([0, 0, 0, 0, 0, 0, 0, 0, 0, 1], size=count).astype(float)

        recent_fail_rate = rng.beta(a=0.45, b=6.5, size=count)
        recent_fail_rate = np.clip(recent_fail_rate, 0.0, 0.35)

        return np.column_stack(
            [normal_hours, attempt_freq, is_new_ip, recent_fail_rate]
        )

    def train(self):
        """Train (or retrain) the IsolationForest model on normal baseline patterns."""
        with self._lock:
            baseline_x = self._generate_normal_baseline()
            model = IsolationForest(
                n_estimators=self.n_estimators,
                contamination=self.contamination,
                random_state=self.random_state,
            )
            model.fit(baseline_x)

            normal_scores = model.decision_function(baseline_x)
            extreme_probes = np.array(
                [
                    [3.0, 6.0, 1.0, 1.0],
                    [2.0, 8.0, 1.0, 0.9],
                    [4.0, 5.0, 1.0, 0.8],
                    [23.0, 10.0, 1.0, 1.0],
                ],
                dtype=float,
            )
            extreme_scores = model.decision_function(extreme_probes)

            self._score_max = float(np.percentile(normal_scores, 95))
            self._score_min = float(min(np.min(extreme_scores), np.min(normal_scores)))
            if self._score_max - self._score_min < 1e-6:
                self._score_max = self._score_min + 0.5

            self.model = model
            self.baseline_samples = int(baseline_x.shape[0])
            self.trained_at = datetime.now(timezone.utc)

    def ensure_trained(self):
        """Train automatically on first use if not already initialized."""
        if self.model is None:
            self.train()

    def _build_explanation(
        self,
        risk_score,
        recommended_action,
        timestamp_utc,
        attempt_frequency,
        is_new_ip,
        recent_failure_rate,
        success,
        user_exists,
        if_anomaly,
    ):
        """Generate a concise, human-readable English security explanation."""
        time_label = _format_hour_12(timestamp_utc)
        hour = timestamp_utc.hour
        fail_pct = int(round(recent_failure_rate * 100))
        is_unusual_hour = hour < 6 or hour >= 23

        reasons = []
        if is_unusual_hour:
            reasons.append(f"unusual login hour ({time_label} UTC)")

        if attempt_frequency >= 3:
            outcome_word = "failed attempts" if not success else "attempts"
            reasons.append(f"{attempt_frequency} rapid {outcome_word} in the last 2 minutes")
        elif attempt_frequency == 2 and not success:
            reasons.append("repeated attempt within 2 minutes")

        if is_new_ip:
            reasons.append("an unrecognized IP address")

        if not user_exists:
            reasons.append("an unknown username")
        elif not success:
            reasons.append("invalid credentials")

        if fail_pct >= 50:
            reasons.append(f"high recent failure rate ({fail_pct}%)")
        elif fail_pct >= 25:
            reasons.append(f"elevated failure rate ({fail_pct}%)")

        if recommended_action == ACTION_TEMP_BLOCKED:
            detail = (
                self._join_reasons(reasons)
                if reasons
                else f"severe anomaly at {time_label} UTC"
            )
            detail_cap = detail[0].upper() + detail[1:]
            flag_note = (
                " Flagged by Isolation Forest;"
                if if_anomaly
                else " Crossed critical risk threshold;"
            )
            return (
                f"High Risk ({risk_score}%): {detail_cap}.{flag_note} "
                f"temporary {TEMP_BLOCK_MINUTES}-minute block enforced."
            )

        if recommended_action == ACTION_CHALLENGE:
            detail = (
                self._join_reasons(reasons)
                if reasons
                else f"unusual login behavior at {time_label} UTC"
            )
            detail_cap = detail[0].upper() + detail[1:]
            return (
                f"Moderate Risk ({risk_score}%): {detail_cap}. "
                f"Step-up verification challenge required."
            )

        if reasons:
            summary = self._join_reasons(reasons)
            return (
                f"Low Risk ({risk_score}%): Login at {time_label} UTC showed {summary}, "
                f"but remained within allowed baseline limits."
            )

        return (
            f"Normal ({risk_score}%): Routine login pattern at {time_label} UTC "
            f"from a recognized IP with no recent failed attempts."
        )

    @staticmethod
    def _join_reasons(items):
        if len(items) == 1:
            return items[0]
        if len(items) == 2:
            return f"{items[0]} and {items[1]}"
        return f"{', '.join(items[:-1])}, and {items[-1]}"

    def analyze(
        self,
        hour_of_day,
        attempt_frequency,
        is_new_ip,
        recent_failure_rate,
        success=True,
        user_exists=True,
        timestamp_utc=None,
    ):
        """
        Analyze one login event and return:
            {
                "risk_score": int (0-100),
                "prediction": "Normal" | "Suspicious",
                "ai_explanation": str,
                "recommended_action": "Allowed" | "Challenge Required" | "Temp Blocked",
                "if_anomaly": bool,
                "features": dict,
            }
        """
        self.ensure_trained()

        ts = timestamp_utc or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        else:
            ts = ts.astimezone(timezone.utc)

        hour_val = float(max(0, min(23, int(hour_of_day))))
        freq_val = float(max(1, int(attempt_frequency)))
        new_ip_val = 1.0 if int(is_new_ip) else 0.0
        fail_rate_val = float(max(0.0, min(1.0, float(recent_failure_rate))))

        vector = np.array([[hour_val, freq_val, new_ip_val, fail_rate_val]], dtype=float)

        raw_score = float(self.model.decision_function(vector)[0])
        if_pred = int(self.model.predict(vector)[0])
        if_anomaly = if_pred == -1

        if_normalized = (self._score_max - raw_score) / (self._score_max - self._score_min)
        if_normalized = float(np.clip(if_normalized, 0.0, 1.0))

        behavioral = 0.05 if success else 0.28
        if hour_val < 6 or hour_val >= 23:
            behavioral += 0.14 if not success else 0.08
        if freq_val >= 3:
            behavioral += min(0.10 * (freq_val - 1), 0.34)
        elif freq_val == 2:
            behavioral += 0.07
        if new_ip_val > 0.5:
            behavioral += 0.18
        if not user_exists:
            behavioral += 0.12
        behavioral += fail_rate_val * 0.28
        behavioral = min(behavioral, 1.0)

        combined = (if_normalized * 0.55) + (behavioral * 0.45)

        if success and new_ip_val == 0.0 and freq_val == 1.0 and fail_rate_val <= 0.15 and 6 <= hour_val <= 22:
            combined = min(combined, 0.24)
        if not success and freq_val >= 4 and fail_rate_val >= 0.75:
            combined = max(combined, 0.84)

        risk_score = int(round(max(4.0, min(99.0, combined * 100.0))))
        recommended_action = recommend_action(risk_score)
        prediction = (
            "Suspicious"
            if (risk_score >= 55 or recommended_action == ACTION_TEMP_BLOCKED or (if_anomaly and not success))
            else "Normal"
        )

        ai_explanation = self._build_explanation(
            risk_score=risk_score,
            recommended_action=recommended_action,
            timestamp_utc=ts,
            attempt_frequency=int(freq_val),
            is_new_ip=int(new_ip_val),
            recent_failure_rate=fail_rate_val,
            success=bool(success),
            user_exists=bool(user_exists),
            if_anomaly=if_anomaly,
        )

        return {
            "risk_score": risk_score,
            "prediction": prediction,
            "ai_explanation": ai_explanation,
            "recommended_action": recommended_action,
            "if_anomaly": if_anomaly,
            "features": {
                "hour_of_day": int(hour_val),
                "attempt_frequency": int(freq_val),
                "is_new_ip": int(new_ip_val),
                "recent_failure_rate": round(fail_rate_val, 3),
            },
        }

    def get_status(self):
        """Return runtime status metadata for the System & Threat Console."""
        trained = self.model is not None
        return {
            "algorithm": "Isolation Forest + Adaptive Auto-Response",
            "library": "scikit-learn + NumPy",
            "status": "Active" if trained else "Initializing",
            "is_trained": trained,
            "n_estimators": self.n_estimators,
            "contamination": self.contamination,
            "baseline_samples": self.baseline_samples,
            "feature_count": len(FEATURE_NAMES),
            "features": list(FEATURE_NAMES),
            "block_minutes": TEMP_BLOCK_MINUTES,
            "thresholds": {
                "allowed": "0–40%",
                "challenge": "41–75%",
                "temp_blocked": "76–100%",
            },
            "trained_at": self.trained_at.isoformat() if self.trained_at else None,
        }


_engine = LoginAnomalyEngine()


def initialize_engine():
    """Explicitly train the shared Isolation Forest engine at application startup."""
    _engine.ensure_trained()
    return _engine.get_status()


def analyze_login_attempt(
    hour_of_day,
    attempt_frequency,
    is_new_ip,
    recent_failure_rate,
    success=True,
    user_exists=True,
    timestamp_utc=None,
):
    """Run explainable anomaly scoring + adaptive action recommendation."""
    return _engine.analyze(
        hour_of_day=hour_of_day,
        attempt_frequency=attempt_frequency,
        is_new_ip=is_new_ip,
        recent_failure_rate=recent_failure_rate,
        success=success,
        user_exists=user_exists,
        timestamp_utc=timestamp_utc,
    )


def get_engine_status():
    """Return status metadata for the shared Isolation Forest engine."""
    return _engine.get_status()


initialize_engine()
