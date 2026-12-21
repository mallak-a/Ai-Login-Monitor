import os
import platform
import socket
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request, session, redirect, url_for
from sqlalchemy import func, text
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash
from models import db, User, LoginAttempt

load_dotenv()

INSTANCE_HOSTNAME = socket.gethostname()


def _as_utc(dt):
    """Ensure a datetime is timezone-aware in UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _detect_runtime_mode():
    """Identify whether this instance is running in Kubernetes, Docker, or a VM/host."""
    if os.environ.get("KUBERNETES_SERVICE_HOST"):
        return "Kubernetes Pod"
    if os.path.exists("/.dockerenv"):
        return "Docker Container"
    return "Virtual Machine / Native Host"


def _evaluate_login_risk(username, ip_address, success, user_exists, reference_time=None, prior_ip_fails=None, prior_user_fails=None):
    """Compute behavioral risk_score (0.00-0.99) and prediction label (<20 chars)."""
    now_utc = _as_utc(reference_time) or datetime.now(timezone.utc)
    window_start = now_utc - timedelta(minutes=15)

    if prior_ip_fails is None:
        prior_ip_fails = (
            LoginAttempt.query.filter(
                LoginAttempt.ip_address == ip_address,
                LoginAttempt.success.is_(False),
                LoginAttempt.timestamp >= window_start,
            ).count()
        )

    if prior_user_fails is None:
        prior_user_fails = (
            LoginAttempt.query.filter(
                LoginAttempt.username == username,
                LoginAttempt.success.is_(False),
                LoginAttempt.timestamp >= window_start,
            ).count()
        )

    score = 0.06 if success else 0.36
    if not user_exists:
        score += 0.14

    score += min(prior_ip_fails * 0.16, 0.38)
    score += min(prior_user_fails * 0.08, 0.20)

    # Slight off-hours signal (00:00-05:00 UTC)
    if 0 <= now_utc.hour < 5 and not success:
        score += 0.05

    risk_score = round(min(max(score, 0.04), 0.99), 2)
    if risk_score >= 0.70:
        prediction = "High Risk"
    elif risk_score >= 0.35:
        prediction = "Suspicious"
    else:
        prediction = "Normal"

    return risk_score, prediction


def _backfill_unscored_attempts():
    """Populate risk_score & prediction for legacy rows where they were left NULL."""
    unscored = (
        LoginAttempt.query.filter(
            (LoginAttempt.risk_score.is_(None)) | (LoginAttempt.prediction.is_(None))
        )
        .order_by(LoginAttempt.timestamp.asc())
        .limit(200)
        .all()
    )
    if not unscored:
        return

    known_users = {u.username for u in User.query.all()}
    ip_fail_history = {}
    user_fail_history = {}

    for attempt in unscored:
        ts = _as_utc(attempt.timestamp) or datetime.now(timezone.utc)
        cutoff = ts - timedelta(minutes=15)

        ip_recent = [t for t in ip_fail_history.get(attempt.ip_address, []) if t >= cutoff]
        user_recent = [t for t in user_fail_history.get(attempt.username, []) if t >= cutoff]

        score, label = _evaluate_login_risk(
            username=attempt.username,
            ip_address=attempt.ip_address,
            success=bool(attempt.success),
            user_exists=(attempt.username in known_users),
            reference_time=ts,
            prior_ip_fails=len(ip_recent),
            prior_user_fails=len(user_recent),
        )
        attempt.risk_score = score
        attempt.prediction = label

        if not attempt.success:
            ip_recent.append(ts)
            user_recent.append(ts)
        ip_fail_history[attempt.ip_address] = ip_recent
        user_fail_history[attempt.username] = user_recent

    db.session.commit()


def _build_timeline_buckets(attempts, bucket_count=12):
    """Group login attempts into adaptive chronological buckets for the chart."""
    if not attempts:
        return []

    dated = [(a, _as_utc(a.timestamp)) for a in attempts if a.timestamp is not None]
    if not dated:
        return []

    dated.sort(key=lambda item: item[1])
    earliest = dated[0][1]
    latest = dated[-1][1]
    span_seconds = (latest - earliest).total_seconds()

    if span_seconds <= 1200:
        step = timedelta(minutes=1)
        fmt = "%H:%M"
    elif span_seconds <= 7200:
        step = timedelta(minutes=10)
        fmt = "%H:%M"
    elif span_seconds <= 86400:
        step = timedelta(hours=2)
        fmt = "%H:%M"
    else:
        step = timedelta(days=1)
        fmt = "%b %d"

    step_secs = step.total_seconds()
    end_epoch = latest.timestamp()
    end_aligned = datetime.fromtimestamp(
        (int(end_epoch // step_secs) + 1) * step_secs,
        tz=timezone.utc,
    )
    start_aligned = end_aligned - step * bucket_count

    buckets = [
        {
            "label": (start_aligned + step * i).strftime(fmt),
            "range_end": (start_aligned + step * (i + 1)).strftime(fmt),
            "success": 0,
            "failed": 0,
            "total": 0,
        }
        for i in range(bucket_count)
    ]

    for attempt, ts in dated:
        idx = int((ts - start_aligned).total_seconds() // step_secs)
        if 0 <= idx < bucket_count:
            if attempt.success:
                buckets[idx]["success"] += 1
            else:
                buckets[idx]["failed"] += 1
            buckets[idx]["total"] += 1

    max_total = max((b["total"] for b in buckets), default=0) or 1
    for bucket in buckets:
        bucket["success_pct"] = round((bucket["success"] / max_total) * 100, 1)
        bucket["failed_pct"] = round((bucket["failed"] / max_total) * 100, 1)

    return buckets


def _build_dashboard_context():
    """Assemble real database telemetry and recent activity for the dashboard."""
    _backfill_unscored_attempts()

    total_attempts = LoginAttempt.query.count()
    success_count = LoginAttempt.query.filter_by(success=True).count()
    failed_count = total_attempts - success_count
    success_rate = round((success_count / total_attempts) * 100, 1) if total_attempts else 0.0
    failure_rate = round((failed_count / total_attempts) * 100, 1) if total_attempts else 0.0

    unique_ips = db.session.query(func.count(func.distinct(LoginAttempt.ip_address))).scalar() or 0
    unique_users = db.session.query(func.count(func.distinct(LoginAttempt.username))).scalar() or 0

    recent_attempts = (
        LoginAttempt.query.order_by(LoginAttempt.timestamp.desc()).limit(100).all()
    )

    ip_stats = {}
    user_counter = Counter()
    scored_attempts = []
    high_risk_count = 0
    for attempt in recent_attempts:
        ip_entry = ip_stats.setdefault(
            attempt.ip_address,
            {"ip": attempt.ip_address, "total": 0, "failed": 0, "success": 0},
        )
        ip_entry["total"] += 1
        if attempt.success:
            ip_entry["success"] += 1
        else:
            ip_entry["failed"] += 1

        user_counter[attempt.username] += 1
        if attempt.risk_score is not None:
            scored_attempts.append(attempt.risk_score)
            if attempt.risk_score >= 0.70:
                high_risk_count += 1

    top_ips = sorted(ip_stats.values(), key=lambda x: (-x["total"], -x["failed"], x["ip"]))[:5]
    max_ip_total = top_ips[0]["total"] if top_ips else 1
    for entry in top_ips:
        entry["bar_pct"] = round((entry["total"] / max_ip_total) * 100, 1)

    top_users = [
        {"username": name, "count": count}
        for name, count in user_counter.most_common(5)
    ]

    avg_risk_score = (
        round(sum(scored_attempts) / len(scored_attempts), 2)
        if scored_attempts
        else None
    )

    latest_timestamp = _as_utc(recent_attempts[0].timestamp) if recent_attempts else None
    timeline_buckets = _build_timeline_buckets(recent_attempts)

    return {
        "attempts": recent_attempts,
        "stats": {
            "total": total_attempts,
            "success": success_count,
            "failed": failed_count,
            "success_rate": success_rate,
            "failure_rate": failure_rate,
            "unique_ips": unique_ips,
            "unique_users": unique_users,
            "avg_risk_score": avg_risk_score,
            "high_risk_count": high_risk_count,
            "latest_timestamp": latest_timestamp,
        },
        "top_ips": top_ips,
        "top_users": top_users,
        "timeline_buckets": timeline_buckets,
    }


def _build_system_context():
    """Collect cloud runtime metadata, DB health latency, and flagged brute-force alerts."""
    _backfill_unscored_attempts()

    t0 = time.perf_counter()
    db_version = "PostgreSQL"
    db_ok = True
    try:
        raw_ver = db.session.execute(text("SHOW server_version")).scalar()
        if raw_ver:
            db_version = f"PostgreSQL {raw_ver.split()[0]}"
    except Exception:
        db_ok = False
    db_latency_ms = round((time.perf_counter() - t0) * 1000, 2)

    parsed_db = urlparse(os.environ.get("DATABASE_URL", ""))
    db_host = parsed_db.hostname or "unknown"
    db_port = parsed_db.port or 5432
    db_name = (parsed_db.path or "/ai_login_monitor").lstrip("/")

    total_users = User.query.count()
    total_attempts = LoginAttempt.query.count()
    failed_attempts = LoginAttempt.query.filter_by(success=False).count()

    recent_attempts = (
        LoginAttempt.query.order_by(LoginAttempt.timestamp.desc()).limit(200).all()
    )

    ip_summary = {}
    for attempt in recent_attempts:
        item = ip_summary.setdefault(
            attempt.ip_address,
            {
                "ip": attempt.ip_address,
                "failed": 0,
                "success": 0,
                "total": 0,
                "max_risk": 0.0,
                "targets": set(),
                "last_seen": _as_utc(attempt.timestamp),
            },
        )
        item["total"] += 1
        if attempt.success:
            item["success"] += 1
        else:
            item["failed"] += 1
        if attempt.risk_score is not None and attempt.risk_score > item["max_risk"]:
            item["max_risk"] = attempt.risk_score
        if attempt.username:
            item["targets"].add(attempt.username)

    flagged_sources = []
    for entry in ip_summary.values():
        if entry["failed"] == 0:
            continue
        severity = "Brute-Force Flagged" if entry["failed"] >= 3 else "Watchlist"
        flagged_sources.append(
            {
                "ip": entry["ip"],
                "failed": entry["failed"],
                "total": entry["total"],
                "max_risk": entry["max_risk"],
                "targets": sorted(entry["targets"]),
                "last_seen": entry["last_seen"],
                "severity": severity,
                "is_critical": entry["failed"] >= 3,
            }
        )

    flagged_sources.sort(key=lambda x: (-x["failed"], -x["max_risk"], x["ip"]))

    return {
        "runtime": {
            "instance_id": INSTANCE_HOSTNAME,
            "deployment_mode": _detect_runtime_mode(),
            "python_version": platform.python_version(),
            "os_platform": f"{platform.system()} {platform.release()}",
            "db_status": "Connected" if db_ok else "Unreachable",
            "db_ok": db_ok,
            "db_version": db_version,
            "db_endpoint": f"{db_host}:{db_port}/{db_name}",
            "db_latency_ms": db_latency_ms,
            "client_ip": request.remote_addr or "unknown",
            "total_users": total_users,
            "total_attempts": total_attempts,
            "failed_attempts": failed_attempts,
            "flagged_ip_count": sum(1 for s in flagged_sources if s["is_critical"]),
        },
        "flagged_sources": flagged_sources,
    }


def create_app():
    app = Flask(__name__)

    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    trusted_proxies = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))
    if trusted_proxies > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=trusted_proxies,
            x_proto=trusted_proxies,
            x_host=trusted_proxies,
        )

    db.init_app(app)

    @app.context_processor
    def inject_runtime_metadata():
        return {
            "instance_id": INSTANCE_HOSTNAME,
            "runtime_mode": _detect_runtime_mode(),
            "is_authenticated": "user_id" in session,
        }

    @app.route("/")
    def home():
        return render_template("login.html")

    @app.route("/login", methods=["POST"])
    def login():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip_address = request.remote_addr or "unknown"

        user = User.query.filter_by(username=username).first()

        success = (
            user is not None
            and check_password_hash(user.password_hash, password)
        )

        risk_score, prediction = _evaluate_login_risk(
            username=username,
            ip_address=ip_address,
            success=success,
            user_exists=(user is not None),
        )

        attempt = LoginAttempt(
            username=username,
            ip_address=ip_address,
            success=success,
            prediction=prediction,
            risk_score=risk_score,
        )

        db.session.add(attempt)
        db.session.commit()

        if success:
            session["user_id"] = user.id
            return render_template(
                "login.html",
                auth_status="success",
                auth_message=f"Authentication verified for {username}. Event #{attempt.id} logged ({prediction}, risk {risk_score:.2f}).",
                last_username=username,
                attempt_id=attempt.id,
            )

        return (
            render_template(
                "login.html",
                auth_status="error",
                auth_message=f"Invalid credentials. Event #{attempt.id} flagged as {prediction} (risk {risk_score:.2f}).",
                last_username=username,
                attempt_id=attempt.id,
            ),
            401,
        )

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("home"))

    @app.route("/dashboard")
    def dashboard():
        if "user_id" not in session:
            return redirect(url_for("home"))
        return render_template("dashboard.html", **_build_dashboard_context())

    @app.route("/system")
    def system_console():
        if "user_id" not in session:
            return redirect(url_for("home"))
        return render_template("system.html", **_build_system_context())

    @app.route("/health")
    def health():
        t0 = time.perf_counter()
        try:
            db.session.execute(text("SELECT 1"))
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            return jsonify(
                {
                    "status": "healthy",
                    "database": "connected",
                    "instance": INSTANCE_HOSTNAME,
                    "mode": _detect_runtime_mode(),
                    "db_latency_ms": latency_ms,
                }
            ), 200
        except Exception as exc:
            return jsonify(
                {
                    "status": "degraded",
                    "database": "unreachable",
                    "instance": INSTANCE_HOSTNAME,
                    "error": str(exc),
                }
            ), 503

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
