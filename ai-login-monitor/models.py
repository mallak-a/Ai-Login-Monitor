from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(120), nullable=True)
    phone_number = db.Column(db.String(20), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow)


class LoginAttempt(db.Model):
    __tablename__ = "login_attempts"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime(timezone=True), default=utcnow, index=True)
    success = db.Column(db.Boolean, nullable=False)
    prediction = db.Column(db.String(20), nullable=True, default="Normal")
    risk_score = db.Column(db.Integer, nullable=True, default=0)
    ai_explanation = db.Column(db.Text, nullable=True)
    action_taken = db.Column(db.String(32), nullable=True, default="Allowed")


class TemporaryBlock(db.Model):
    __tablename__ = "temporary_blocks"

    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(64), nullable=False, index=True)  # IP address or username
    target_type = db.Column(db.String(16), nullable=False, default="ip")  # "ip" or "user"
    reason = db.Column(db.Text, nullable=True)
    blocked_at = db.Column(db.DateTime(timezone=True), default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
