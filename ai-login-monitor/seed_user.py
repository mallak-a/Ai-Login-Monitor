"""
Seed local test users plus realistic normal baseline logins, medium-risk challenge
attempts, and high-risk brute-force attempts so the dashboard immediately displays
all adaptive AI states: Allowed, Challenge Required, and Temp Blocked.
"""

from datetime import datetime, timedelta, timezone
from getpass import getpass
import os
import sys

from werkzeug.security import generate_password_hash

from ai_engine import ACTION_TEMP_BLOCKED, TEMP_BLOCK_MINUTES, analyze_login_attempt
from app import app
from models import LoginAttempt, TemporaryBlock, User, db


def _upsert_user(username, password, email=None, phone_number=None):
    user = User.query.filter_by(username=username).first()
    if user:
        user.password_hash = generate_password_hash(password)
        if email:
            user.email = email
        if phone_number:
            user.phone_number = phone_number
        print(f"Updated password for user '{username}'.")
    else:
        user = User(
            username=username,
            password_hash=generate_password_hash(password),
            email=email,
            phone_number=phone_number,
        )
        db.session.add(user)
        print(f"Created user '{username}'.")
    return user


def _seed_login_history(force=False):
    existing = LoginAttempt.query.count()
    if existing > 0 and not force:
        print(f"Skipping baseline log seeding ({existing} login_attempts already exist).")
        print("Pass --force if you want to append additional simulated AI baseline logs.")
        return

    now_utc = datetime.now(timezone.utc)
    today_base = now_utc.replace(minute=0, second=0, microsecond=0)
    yesterday_day = (today_base - timedelta(days=1)).replace(hour=10, minute=12)
    attack_night = today_base.replace(hour=3, minute=12)
    if attack_night > now_utc:
        attack_night -= timedelta(days=1)

    events = [
        # Normal baseline logins -> Allowed (0-40%)
        {"username": "mallak", "ip": "192.168.1.24", "ts": yesterday_day, "success": True, "exists": True},
        {"username": "Zeyad", "ip": "192.168.1.30", "ts": yesterday_day + timedelta(hours=1, minutes=18), "success": True, "exists": True},
        {"username": "mallak", "ip": "192.168.1.24", "ts": yesterday_day + timedelta(hours=3, minutes=5), "success": True, "exists": True},
        {"username": "Zeyad", "ip": "192.168.1.30", "ts": yesterday_day + timedelta(hours=5, minutes=40), "success": True, "exists": True},
        {"username": "mallak", "ip": "192.168.1.24", "ts": yesterday_day + timedelta(hours=8, minutes=10), "success": True, "exists": True},
        # Single typo then successful login -> Challenge Required / Allowed
        {"username": "mallak", "ip": "192.168.1.24", "ts": yesterday_day + timedelta(hours=10, minutes=22), "success": False, "exists": True},
        {"username": "mallak", "ip": "192.168.1.24", "ts": yesterday_day + timedelta(hours=10, minutes=23), "success": True, "exists": True},
        # Medium-risk suspicious probes from unrecognized IP -> Challenge Required (41-75%)
        {"username": "Zeyad", "ip": "198.51.100.77", "ts": attack_night + timedelta(minutes=8), "success": False, "exists": True},
        {"username": "Zeyad", "ip": "198.51.100.77", "ts": attack_night + timedelta(minutes=8, seconds=40), "success": False, "exists": True},
        # High-risk brute-force burst from unrecognized IP -> Temp Blocked (76-100%)
        {"username": "mallak", "ip": "203.0.113.45", "ts": attack_night, "success": False, "exists": True},
        {"username": "mallak", "ip": "203.0.113.45", "ts": attack_night + timedelta(seconds=35), "success": False, "exists": True},
        {"username": "admin", "ip": "203.0.113.45", "ts": attack_night + timedelta(seconds=70), "success": False, "exists": False},
        {"username": "mallak", "ip": "203.0.113.45", "ts": attack_night + timedelta(seconds=105), "success": False, "exists": True},
        {"username": "root", "ip": "203.0.113.45", "ts": attack_night + timedelta(seconds=140), "success": False, "exists": False},
        # Recent normal daytime login
        {"username": "mallak", "ip": "192.168.1.24", "ts": now_utc - timedelta(minutes=12), "success": True, "exists": True},
    ]

    history = []
    known_success_pairs = set()
    blocked_ips_seeded = set()

    for item in events:
        ts = item["ts"]
        username = item["username"]
        ip = item["ip"]
        success = item["success"]
        user_exists = item["exists"]

        two_min_ago = ts - timedelta(minutes=2)
        fifteen_min_ago = ts - timedelta(minutes=15)

        freq_2m = 1 + sum(
            1
            for prev in history
            if prev["ts"] >= two_min_ago and (prev["ip"] == ip or prev["username"] == username)
        )
        recent_15m = [
            prev
            for prev in history
            if prev["ts"] >= fifteen_min_ago and (prev["ip"] == ip or prev["username"] == username)
        ]
        recent_total = len(recent_15m) + 1
        recent_fails = sum(1 for prev in recent_15m if not prev["success"]) + (0 if success else 1)
        failure_rate = recent_fails / recent_total
        is_new_ip = 0 if (username, ip) in known_success_pairs else 1

        analysis = analyze_login_attempt(
            hour_of_day=ts.hour,
            attempt_frequency=freq_2m,
            is_new_ip=is_new_ip,
            recent_failure_rate=failure_rate,
            success=success,
            user_exists=user_exists,
            timestamp_utc=ts,
        )

        db.session.add(
            LoginAttempt(
                username=username,
                ip_address=ip,
                timestamp=ts,
                success=success,
                prediction=analysis["prediction"],
                risk_score=analysis["risk_score"],
                ai_explanation=analysis["ai_explanation"],
                action_taken=analysis["recommended_action"],
            )
        )

        if analysis["recommended_action"] == ACTION_TEMP_BLOCKED and ip not in blocked_ips_seeded:
            blocked_ips_seeded.add(ip)
            db.session.add(
                TemporaryBlock(
                    target=ip,
                    target_type="ip",
                    reason=analysis["ai_explanation"],
                    blocked_at=now_utc,
                    expires_at=now_utc + timedelta(minutes=TEMP_BLOCK_MINUTES),
                    is_active=True,
                )
            )

        history.append({"username": username, "ip": ip, "ts": ts, "success": success})
        if success:
            known_success_pairs.add((username, ip))

    db.session.commit()
    print(
        f"Seeded {len(events)} login attempts (Allowed / Challenge Required / Temp Blocked) "
        f"and {len(blocked_ips_seeded)} active temporary block(s)."
    )


if __name__ == "__main__":
    force_seed = "--force" in sys.argv
    with app.app_context():
        db.create_all()

        username = os.environ.get("SEED_USERNAME", "mallak")
        password = os.environ.get("SEED_PASSWORD")
        if not password:
            if sys.stdin.isatty():
                password = getpass(f"Enter password for test user '{username}': ")
            else:
                password = "ChangeMe123!"
                print(f"Non-interactive shell detected; using default local seed password for '{username}'.")

        seed_email = os.environ.get("SEED_EMAIL", "").strip() or None
        seed_phone = os.environ.get("SEED_PHONE", "").strip() or None
        _upsert_user(username, password, email=seed_email, phone_number=seed_phone)
        if not User.query.filter_by(username="Zeyad").first():
            _upsert_user("Zeyad", password, email=seed_email, phone_number=seed_phone)

        db.session.commit()
        _seed_login_history(force=force_seed)
