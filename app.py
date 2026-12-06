
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from flask import Flask, render_template, request, session, redirect, url_for
from sqlalchemy import func
from werkzeug.security import check_password_hash
from models import db, User, LoginAttempt

load_dotenv()


def _as_utc(dt):
    """Ensure a datetime is timezone-aware in UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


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

    # Adapt bucket width to the actual data span so both live tests and multi-day logs read cleanly.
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
            "latest_timestamp": latest_timestamp,
        },
        "top_ips": top_ips,
        "top_users": top_users,
        "timeline_buckets": timeline_buckets,
    }


def create_app():
    app = Flask(__name__)

    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)

    @app.route("/")
    def home():
        return render_template("login.html")

    @app.route("/login", methods=["POST"])
    def login():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()

        success = (
            user is not None
            and check_password_hash(user.password_hash, password)
        )

        attempt = LoginAttempt(
            username=username,
            ip_address=request.remote_addr or "unknown",
            success=success,
        )

        db.session.add(attempt)
        db.session.commit()

        if success:
            session["user_id"] = user.id
            return render_template(
                "login.html",
                auth_status="success",
                auth_message=f"Authentication verified for {username}. Session event #{attempt.id} logged.",
                last_username=username,
                attempt_id=attempt.id,
            )

        return (
            render_template(
                "login.html",
                auth_status="error",
                auth_message="Invalid credentials. Failed attempt recorded in security telemetry.",
                last_username=username,
                attempt_id=attempt.id,
            ),
            401,
        )

    @app.route("/dashboard")
    def dashboard():
        if "user_id" not in session:
            return redirect(url_for("home"))
        return render_template("dashboard.html", **_build_dashboard_context())

    return app

app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
