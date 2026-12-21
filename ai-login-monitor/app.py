import os
import platform
import secrets
import socket
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy import func, or_, text
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

from ai_engine import (
    ACTION_ALLOWED,
    ACTION_CHALLENGE,
    ACTION_TEMP_BLOCKED,
    TEMP_BLOCK_MINUTES,
    analyze_login_attempt,
    get_engine_status,
    initialize_engine,
    recommend_action,
)
from models import LoginAttempt, TemporaryBlock, User, db
from otp_service import (
    generate_otp_code,
    get_otp_status,
    hash_otp_code,
    is_valid_otp_format,
    mask_email,
    normalize_email,
    send_email_otp,
    verify_otp_hash,
)

load_dotenv()

INSTANCE_HOSTNAME = socket.gethostname()


def _as_utc(dt):
    """Ensure a datetime is timezone-aware in UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_risk_score(raw_score):
    """Convert legacy 0.0-1.0 float scores into 0-100 integer percentages."""
    if raw_score is None:
        return None
    val = float(raw_score)
    if 0.0 <= val <= 1.0:
        return int(round(val * 100))
    return int(round(max(0.0, min(100.0, val))))


def _detect_runtime_mode():
    """Identify whether this instance is running in Kubernetes, Docker, or a VM/host."""
    if os.environ.get("KUBERNETES_SERVICE_HOST"):
        return "Kubernetes Pod"
    if os.path.exists("/.dockerenv"):
        return "Docker Container"
    return "Virtual Machine / Native Host"


def _get_active_block(ip_address, username=None):
    """Return an active TemporaryBlock matching ip_address or username, or None."""
    now_utc = datetime.now(timezone.utc)
    # Expire stale blocks lazily
    TemporaryBlock.query.filter(
        TemporaryBlock.is_active.is_(True),
        TemporaryBlock.expires_at <= now_utc,
    ).update({"is_active": False}, synchronize_session=False)
    db.session.commit()

    targets = [ip_address]
    if username:
        targets.append(username)

    return (
        TemporaryBlock.query.filter(
            TemporaryBlock.is_active.is_(True),
            TemporaryBlock.target.in_(targets),
            TemporaryBlock.expires_at > now_utc,
        )
        .order_by(TemporaryBlock.expires_at.desc())
        .first()
    )


def _list_active_blocks():
    """Return all currently active TemporaryBlock rows with remaining seconds."""
    now_utc = datetime.now(timezone.utc)
    TemporaryBlock.query.filter(
        TemporaryBlock.is_active.is_(True),
        TemporaryBlock.expires_at <= now_utc,
    ).update({"is_active": False}, synchronize_session=False)
    db.session.commit()

    blocks = (
        TemporaryBlock.query.filter(
            TemporaryBlock.is_active.is_(True),
            TemporaryBlock.expires_at > now_utc,
        )
        .order_by(TemporaryBlock.expires_at.desc())
        .all()
    )

    items = []
    for block in blocks:
        exp = _as_utc(block.expires_at)
        remaining_sec = max(0, int((exp - now_utc).total_seconds())) if exp else 0
        items.append(
            {
                "id": block.id,
                "target": block.target,
                "target_type": block.target_type,
                "reason": block.reason or "High-risk anomaly detected.",
                "blocked_at": _as_utc(block.blocked_at),
                "expires_at": exp,
                "remaining_seconds": remaining_sec,
            }
        )
    return items


def _create_temp_block(target, target_type, reason, minutes=TEMP_BLOCK_MINUTES):
    """Create or extend a 5-minute temporary block in PostgreSQL."""
    now_utc = datetime.now(timezone.utc)
    expires_at = now_utc + timedelta(minutes=minutes)

    existing = (
        TemporaryBlock.query.filter_by(target=target, is_active=True)
        .order_by(TemporaryBlock.expires_at.desc())
        .first()
    )
    if existing:
        existing.blocked_at = now_utc
        existing.expires_at = expires_at
        existing.reason = reason
        db.session.commit()
        return existing

    block = TemporaryBlock(
        target=target,
        target_type=target_type,
        reason=reason,
        blocked_at=now_utc,
        expires_at=expires_at,
        is_active=True,
    )
    db.session.add(block)
    db.session.commit()
    return block


def _extract_behavioral_features(username, ip_address, success, reference_time=None):
    """Extract the 4 behavioral features from PostgreSQL login history."""
    now_utc = _as_utc(reference_time) or datetime.now(timezone.utc)
    two_min_ago = now_utc - timedelta(minutes=2)
    fifteen_min_ago = now_utc - timedelta(minutes=15)

    same_actor = or_(
        LoginAttempt.ip_address == ip_address,
        LoginAttempt.username == username,
    )

    prior_freq_2m = (
        LoginAttempt.query.filter(
            same_actor,
            LoginAttempt.timestamp >= two_min_ago,
        ).count()
    )
    attempt_frequency = prior_freq_2m + 1

    has_prior_success_from_ip = (
        LoginAttempt.query.filter(
            LoginAttempt.username == username,
            LoginAttempt.ip_address == ip_address,
            LoginAttempt.success.is_(True),
        ).first()
        is not None
    )
    is_new_ip = 0 if has_prior_success_from_ip else 1

    recent_total_prior = (
        LoginAttempt.query.filter(
            same_actor,
            LoginAttempt.timestamp >= fifteen_min_ago,
        ).count()
    )
    recent_failed_prior = (
        LoginAttempt.query.filter(
            same_actor,
            LoginAttempt.success.is_(False),
            LoginAttempt.timestamp >= fifteen_min_ago,
        ).count()
    )
    recent_total = recent_total_prior + 1
    recent_failed = recent_failed_prior + (0 if success else 1)
    recent_failure_rate = recent_failed / recent_total

    return {
        "hour_of_day": now_utc.hour,
        "attempt_frequency": attempt_frequency,
        "is_new_ip": is_new_ip,
        "recent_failure_rate": recent_failure_rate,
        "timestamp_utc": now_utc,
    }


def _evaluate_login_ai(username, ip_address, success, user_exists, reference_time=None):
    """Extract features and run Isolation Forest + adaptive auto-response."""
    features = _extract_behavioral_features(
        username=username,
        ip_address=ip_address,
        success=success,
        reference_time=reference_time,
    )
    return analyze_login_attempt(
        hour_of_day=features["hour_of_day"],
        attempt_frequency=features["attempt_frequency"],
        is_new_ip=features["is_new_ip"],
        recent_failure_rate=features["recent_failure_rate"],
        success=success,
        user_exists=user_exists,
        timestamp_utc=features["timestamp_utc"],
    )


def _backfill_unscored_attempts():
    """Populate AI columns on legacy rows where score/prediction/explanation/action are missing."""
    unscored = (
        LoginAttempt.query.filter(
            or_(
                LoginAttempt.risk_score.is_(None),
                LoginAttempt.prediction.is_(None),
                LoginAttempt.ai_explanation.is_(None),
                LoginAttempt.action_taken.is_(None),
            )
        )
        .order_by(LoginAttempt.timestamp.asc())
        .limit(200)
        .all()
    )
    if not unscored:
        return

    known_users = {u.username for u in User.query.all()}
    history = []
    known_success_pairs = set()

    for attempt in unscored:
        ts = _as_utc(attempt.timestamp) or datetime.now(timezone.utc)
        two_min_ago = ts - timedelta(minutes=2)
        fifteen_min_ago = ts - timedelta(minutes=15)

        freq_2m = 1 + sum(
            1
            for prev in history
            if prev["ts"] >= two_min_ago
            and (prev["ip"] == attempt.ip_address or prev["username"] == attempt.username)
        )
        recent_15m = [
            prev
            for prev in history
            if prev["ts"] >= fifteen_min_ago
            and (prev["ip"] == attempt.ip_address or prev["username"] == attempt.username)
        ]
        recent_total = len(recent_15m) + 1
        recent_fails = sum(1 for prev in recent_15m if not prev["success"]) + (
            0 if attempt.success else 1
        )
        fail_rate = recent_fails / recent_total
        is_new_ip = 0 if (attempt.username, attempt.ip_address) in known_success_pairs else 1

        analysis = analyze_login_attempt(
            hour_of_day=ts.hour,
            attempt_frequency=freq_2m,
            is_new_ip=is_new_ip,
            recent_failure_rate=fail_rate,
            success=bool(attempt.success),
            user_exists=(attempt.username in known_users),
            timestamp_utc=ts,
        )

        attempt.risk_score = analysis["risk_score"]
        attempt.prediction = analysis["prediction"]
        attempt.ai_explanation = analysis["ai_explanation"]
        attempt.action_taken = analysis["recommended_action"]

        history.append(
            {
                "username": attempt.username,
                "ip": attempt.ip_address,
                "ts": ts,
                "success": bool(attempt.success),
            }
        )
        if attempt.success:
            known_success_pairs.add((attempt.username, attempt.ip_address))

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
    """Assemble real database telemetry, AI insights, and active temporary blocks."""
    _backfill_unscored_attempts()

    active_blocks = _list_active_blocks()
    blocked_targets = {b["target"] for b in active_blocks}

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
    suspicious_count = 0
    challenge_count = 0
    blocked_count = 0

    for attempt in recent_attempts:
        score = _normalize_risk_score(attempt.risk_score)
        attempt.display_risk_score = score
        attempt.display_action = attempt.action_taken or recommend_action(score or 0)
        attempt.is_currently_blocked = (
            attempt.ip_address in blocked_targets or attempt.username in blocked_targets
        )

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
        if score is not None:
            scored_attempts.append(score)
        if attempt.prediction == "Suspicious":
            suspicious_count += 1
        if attempt.display_action == ACTION_CHALLENGE:
            challenge_count += 1
        elif attempt.display_action == ACTION_TEMP_BLOCKED:
            blocked_count += 1

    top_ips = sorted(ip_stats.values(), key=lambda x: (-x["total"], -x["failed"], x["ip"]))[:5]
    max_ip_total = top_ips[0]["total"] if top_ips else 1
    for entry in top_ips:
        entry["bar_pct"] = round((entry["total"] / max_ip_total) * 100, 1)

    top_users = [
        {"username": name, "count": count}
        for name, count in user_counter.most_common(5)
    ]

    avg_risk_score = (
        int(round(sum(scored_attempts) / len(scored_attempts)))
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
            "suspicious_count": suspicious_count,
            "challenge_count": challenge_count,
            "blocked_count": blocked_count,
            "active_block_count": len(active_blocks),
            "latest_timestamp": latest_timestamp,
        },
        "active_blocks": active_blocks,
        "blocked_targets": blocked_targets,
        "top_ips": top_ips,
        "top_users": top_users,
        "timeline_buckets": timeline_buckets,
        "ai_engine": get_engine_status(),
    }


def _build_system_context():
    """Collect cloud runtime metadata, DB health latency, AI engine status, and active blocks."""
    _backfill_unscored_attempts()
    active_blocks = _list_active_blocks()
    blocked_targets = {b["target"] for b in active_blocks}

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
        score = _normalize_risk_score(attempt.risk_score) or 0
        item = ip_summary.setdefault(
            attempt.ip_address,
            {
                "ip": attempt.ip_address,
                "failed": 0,
                "success": 0,
                "total": 0,
                "max_risk": 0,
                "targets": set(),
                "last_seen": _as_utc(attempt.timestamp),
            },
        )
        item["total"] += 1
        if attempt.success:
            item["success"] += 1
        else:
            item["failed"] += 1
        if score > item["max_risk"]:
            item["max_risk"] = score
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
                "is_blocked": entry["ip"] in blocked_targets,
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
            "active_block_count": len(active_blocks),
        },
        "active_blocks": active_blocks,
        "flagged_sources": flagged_sources,
        "ai_engine": get_engine_status(),
        "otp_status": get_otp_status(),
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
    initialize_engine()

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

    OTP_TTL_SECONDS = 300
    OTP_RESEND_COOLDOWN_SECONDS = 30
    OTP_MAX_RESENDS = 3
    OTP_MAX_VERIFY_ATTEMPTS = 5

    def _render_challenge_page(pending, auth_message, status_code=200, demo_code=None):
        now = time.time()
        expires_in = max(0, int(pending.get("expires_at", 0) - now))
        resend_in = max(
            0,
            int(pending.get("otp_last_sent_at", 0) + OTP_RESEND_COOLDOWN_SECONDS - now),
        ) if pending.get("otp_sent") else 0
        return (
            render_template(
                "login.html",
                auth_status="challenge",
                auth_message=auth_message,
                ai_explanation=pending.get("ai_explanation"),
                last_username=pending.get("username", ""),
                risk_score=pending.get("risk_score", 55),
                otp_pending=True,
                otp_sent=bool(pending.get("otp_sent")),
                otp_email_value=pending.get("email", ""),
                otp_masked_email=pending.get("masked_email", ""),
                otp_mode=pending.get("otp_mode", "simulated"),
                challenge_code_hint=demo_code if pending.get("otp_mode") == "simulated" else None,
                challenge_expires_seconds=expires_in,
                otp_resend_seconds=resend_in,
                otp_status=get_otp_status(),
            ),
            status_code,
        )

    @app.route("/otp/send", methods=["POST"])
    def send_otp():
        pending = session.get("pending_challenge")
        if not pending or time.time() > pending.get("expires_at", 0):
            session.pop("pending_challenge", None)
            return (
                render_template(
                    "login.html",
                    auth_status="error",
                    auth_message="Verification challenge expired. Please sign in again.",
                ),
                401,
            )

        raw_email = request.form.get("email", "").strip()
        if not raw_email:
            raw_email = pending.get("email", "")
        normalized = normalize_email(raw_email)
        if not normalized:
            return _render_challenge_page(
                pending,
                "Enter a valid Gmail / email address (e.g. name@gmail.com).",
                status_code=400,
            )

        now = time.time()
        last_sent = pending.get("otp_last_sent_at", 0)
        resends = int(pending.get("otp_resends", 0))
        if pending.get("otp_sent") and (now - last_sent) < OTP_RESEND_COOLDOWN_SECONDS:
            wait_sec = max(1, int(OTP_RESEND_COOLDOWN_SECONDS - (now - last_sent)))
            return _render_challenge_page(
                pending,
                f"Please wait {wait_sec}s before requesting another Gmail OTP code.",
                status_code=429,
                demo_code=pending.get("demo_code_hint"),
            )

        if resends >= OTP_MAX_RESENDS:
            return _render_challenge_page(
                pending,
                "Maximum OTP resend limit reached for this challenge. Please sign in again.",
                status_code=429,
                demo_code=pending.get("demo_code_hint"),
            )

        nonce = secrets.token_hex(16)
        code = generate_otp_code()
        result = send_email_otp(normalized, code, pending.get("username", "user"))
        if not result["ok"]:
            return _render_challenge_page(
                pending,
                result["message"],
                status_code=502,
            )

        pending.update(
            {
                "email": normalized,
                "masked_email": result["masked_email"],
                "otp_nonce": nonce,
                "otp_hash": hash_otp_code(code, app.config["SECRET_KEY"], nonce),
                "otp_mode": result["mode"],
                "otp_sent": True,
                "otp_last_sent_at": now,
                "otp_resends": resends + (1 if last_sent else 0),
                "otp_attempts": 0,
                "expires_at": now + OTP_TTL_SECONDS,
                "demo_code_hint": result.get("demo_code") if result["mode"] == "simulated" else None,
            }
        )
        session["pending_challenge"] = pending

        return _render_challenge_page(
            pending,
            result["message"],
            status_code=200,
            demo_code=result.get("demo_code"),
        )

    @app.route("/login", methods=["POST"])
    def login():
        ip_address = request.remote_addr or "unknown"
        verification_code = request.form.get("verification_code", "").strip()

        # Step 1: Check if completing a Gmail OTP step-up challenge
        pending = session.get("pending_challenge")
        if verification_code and pending:
            if time.time() > pending.get("expires_at", 0):
                session.pop("pending_challenge", None)
                return (
                    render_template(
                        "login.html",
                        auth_status="error",
                        auth_message="Verification challenge expired. Please sign in again.",
                        last_username=pending.get("username", ""),
                    ),
                    401,
                )

            if not pending.get("otp_sent") or not pending.get("otp_hash"):
                return _render_challenge_page(
                    pending,
                    "Please enter your Gmail address and request an OTP code first.",
                    status_code=400,
                )

            if not is_valid_otp_format(verification_code):
                return _render_challenge_page(
                    pending,
                    "Enter the exact 6-digit numeric verification code.",
                    status_code=400,
                    demo_code=pending.get("demo_code_hint"),
                )

            attempts = int(pending.get("otp_attempts", 0)) + 1
            if verify_otp_hash(
                verification_code,
                pending.get("otp_hash"),
                app.config["SECRET_KEY"],
                pending.get("otp_nonce", ""),
            ):
                user_id = pending.get("user_id")
                username = pending.get("username", "")
                verified_email = pending.get("email")
                if user_id and verified_email:
                    db_user = db.session.get(User, user_id)
                    if db_user and not db_user.email:
                        db_user.email = verified_email
                        db.session.commit()
                masked = pending.get("masked_email") or mask_email(verified_email)
                session.pop("pending_challenge", None)
                session["user_id"] = user_id
                return render_template(
                    "login.html",
                    auth_status="success",
                    auth_message=(
                        f"Gmail OTP verified for {username} ({masked}). "
                        f"Session granted after step-up challenge."
                    ),
                    ai_explanation=pending.get("ai_explanation"),
                    last_username=username,
                    attempt_id=pending.get("attempt_id"),
                )

            if attempts >= OTP_MAX_VERIFY_ATTEMPTS:
                session.pop("pending_challenge", None)
                return (
                    render_template(
                        "login.html",
                        auth_status="error",
                        auth_message="Too many invalid OTP attempts. Please sign in again.",
                        last_username=pending.get("username", ""),
                    ),
                    403,
                )

            pending["otp_attempts"] = attempts
            session["pending_challenge"] = pending
            return _render_challenge_page(
                pending,
                f"Invalid verification code ({OTP_MAX_VERIFY_ATTEMPTS - attempts} attempts left).",
                status_code=403,
                demo_code=pending.get("demo_code_hint"),
            )

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Step 2: Check active 5-minute adaptive temporary block before checking password
        active_block = _get_active_block(ip_address, username)
        if active_block:
            exp = _as_utc(active_block.expires_at)
            remaining = max(1, int((exp - datetime.now(timezone.utc)).total_seconds()))
            mins, secs = divmod(remaining, 60)
            explanation = (
                f"Blocked by Adaptive Auto-Response: '{active_block.target}' is under a "
                f"temporary {TEMP_BLOCK_MINUTES}-minute cooldown ({mins}m {secs}s remaining)."
            )
            attempt = LoginAttempt(
                username=username or "unknown",
                ip_address=ip_address,
                success=False,
                prediction="Suspicious",
                risk_score=95,
                ai_explanation=explanation,
                action_taken=ACTION_TEMP_BLOCKED,
            )
            db.session.add(attempt)
            db.session.commit()
            return (
                render_template(
                    "login.html",
                    auth_status="blocked",
                    auth_message=f"Temporarily blocked ({mins}m {secs}s remaining). Contact an admin to unblock.",
                    ai_explanation=explanation,
                    last_username=username,
                    attempt_id=attempt.id,
                    risk_score=95,
                    remaining_seconds=remaining,
                ),
                429,
            )

        # Step 3: Verify credentials and run Isolation Forest + Adaptive Auto-Response
        user = User.query.filter_by(username=username).first()
        success = user is not None and check_password_hash(user.password_hash, password)

        analysis = _evaluate_login_ai(
            username=username,
            ip_address=ip_address,
            success=success,
            user_exists=(user is not None),
        )
        risk_score = analysis["risk_score"]
        prediction = analysis["prediction"]
        ai_explanation = analysis["ai_explanation"]
        recommended_action = analysis["recommended_action"]

        attempt = LoginAttempt(
            username=username,
            ip_address=ip_address,
            success=success,
            prediction=prediction,
            risk_score=risk_score,
            ai_explanation=ai_explanation,
            action_taken=recommended_action,
        )
        db.session.add(attempt)
        db.session.commit()

        # Tier 3: 76-100 -> Temp Blocked (5 minutes)
        if recommended_action == ACTION_TEMP_BLOCKED:
            _create_temp_block(
                target=ip_address,
                target_type="ip",
                reason=ai_explanation,
                minutes=TEMP_BLOCK_MINUTES,
            )
            session.pop("pending_challenge", None)
            return (
                render_template(
                    "login.html",
                    auth_status="blocked",
                    auth_message=(
                        f"Access temporarily blocked for {TEMP_BLOCK_MINUTES} minutes. "
                        f"Event #{attempt.id} scored {risk_score}% ({prediction})."
                    ),
                    ai_explanation=ai_explanation,
                    last_username=username,
                    attempt_id=attempt.id,
                    risk_score=risk_score,
                    remaining_seconds=TEMP_BLOCK_MINUTES * 60,
                ),
                429,
            )

        # Tier 2: 41-75 -> Challenge Required (Gmail OTP)
        if recommended_action == ACTION_CHALLENGE:
            if success and user is not None:
                now = time.time()
                saved_email = normalize_email(user.email or "")
                pending = {
                    "user_id": user.id,
                    "username": user.username,
                    "attempt_id": attempt.id,
                    "risk_score": risk_score,
                    "ai_explanation": ai_explanation,
                    "expires_at": now + OTP_TTL_SECONDS,
                    "email": saved_email or "",
                    "masked_email": mask_email(saved_email) if saved_email else "",
                    "otp_sent": False,
                    "otp_last_sent_at": 0,
                    "otp_resends": 0,
                    "otp_attempts": 0,
                    "otp_mode": "live" if get_otp_status()["configured"] else "simulated",
                    "demo_code_hint": None,
                }

                # Automatically send Gmail OTP if user already has a verified email
                if saved_email:
                    nonce = secrets.token_hex(16)
                    code = generate_otp_code()
                    result = send_email_otp(saved_email, code, user.username)
                    if result["ok"]:
                        pending.update(
                            {
                                "otp_nonce": nonce,
                                "otp_hash": hash_otp_code(code, app.config["SECRET_KEY"], nonce),
                                "otp_mode": result["mode"],
                                "otp_sent": True,
                                "otp_last_sent_at": now,
                                "demo_code_hint": result.get("demo_code")
                                if result["mode"] == "simulated"
                                else None,
                            }
                        )
                        session["pending_challenge"] = pending
                        return _render_challenge_page(
                            pending,
                            result["message"],
                            status_code=200,
                            demo_code=result.get("demo_code"),
                        )

                session["pending_challenge"] = pending
                return _render_challenge_page(
                    pending,
                    (
                        f"Gmail OTP verification required ({risk_score}% risk). "
                        "Enter your Gmail address to receive a 6-digit verification code."
                    ),
                    status_code=200,
                )

            return (
                render_template(
                    "login.html",
                    auth_status="challenge",
                    auth_message=(
                        f"Invalid password. Event #{attempt.id} triggered "
                        f"Challenge Required ({risk_score}% risk). Enter the correct password to receive the OTP prompt."
                    ),
                    ai_explanation=ai_explanation,
                    last_username=username,
                    attempt_id=attempt.id,
                    risk_score=risk_score,
                ),
                401,
            )

        # Tier 1: 0-40 -> Allowed
        if success and user is not None:
            session.pop("pending_challenge", None)
            session["user_id"] = user.id
            return render_template(
                "login.html",
                auth_status="success",
                auth_message=(
                    f"Authentication verified for {username}. "
                    f"Event #{attempt.id} allowed ({risk_score}% risk)."
                ),
                ai_explanation=ai_explanation,
                last_username=username,
                attempt_id=attempt.id,
            )

        return (
            render_template(
                "login.html",
                auth_status="error",
                auth_message=(
                    f"Invalid credentials. Event #{attempt.id} scored "
                    f"{risk_score}% ({recommended_action})."
                ),
                ai_explanation=ai_explanation,
                last_username=username,
                attempt_id=attempt.id,
            ),
            401,
        )

    @app.route("/unblock/<path:ip_or_user>", methods=["POST", "GET"])
    def unblock_target(ip_or_user):
        if "user_id" not in session:
            if request.accept_mimetypes.best == "application/json":
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("home"))

        target = ip_or_user.strip()
        updated = (
            TemporaryBlock.query.filter_by(target=target, is_active=True)
            .update({"is_active": False}, synchronize_session=False)
        )
        db.session.commit()

        if request.accept_mimetypes.best == "application/json" or request.is_json:
            return jsonify(
                {
                    "status": "unblocked",
                    "target": target,
                    "cleared": updated,
                }
            ), 200

        next_page = request.args.get("next", "dashboard")
        if next_page == "system":
            return redirect(url_for("system_console"))
        return redirect(url_for("dashboard"))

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
        ai_status = get_engine_status()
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
                    "ai_engine": f"{ai_status['algorithm']}: {ai_status['status']}",
                    "otp_status": get_otp_status(),
                }
            ), 200
        except Exception as exc:
            return jsonify(
                {
                    "status": "degraded",
                    "database": "unreachable",
                    "instance": INSTANCE_HOSTNAME,
                    "ai_engine": f"{ai_status['algorithm']}: {ai_status['status']}",
                    "error": str(exc),
                }
            ), 503

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
