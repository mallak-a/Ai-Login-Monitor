"""
Gmail / Email OTP delivery service for AI Login Monitor (Flask backend).

Uses Python's standard library smtplib (STARTTLS) with Gmail App Passwords when
SMTP_USER and SMTP_PASSWORD are set in the environment:
  - SMTP_HOST (default: smtp.gmail.com)
  - SMTP_PORT (default: 587)
  - SMTP_USER (your Gmail address)
  - SMTP_PASSWORD (your 16-character Gmail App Password)
  - SMTP_FROM (optional sender address; defaults to SMTP_USER)

Falls back cleanly to Simulated Email demo mode when SMTP credentials are not
configured so local development works immediately without hardcoded secrets.
"""

from email.message import EmailMessage
import hashlib
import hmac
import os
import re
import secrets
import smtplib
import ssl

EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}$")
OTP_CODE_PATTERN = re.compile(r"^\d{6}$")
SIMULATED_DEMO_CODE = "246810"


def _strip_header_crlf(value):
    """Strip CR/LF characters to prevent email header injection."""
    return re.sub(r"[\r\n]+", " ", str(value or "")).strip()


def normalize_email(raw_email):
    """Normalize and validate an email address."""
    if not isinstance(raw_email, str):
        return None
    cleaned = raw_email.strip().lower()
    if len(cleaned) > 120 or not EMAIL_PATTERN.match(cleaned):
        return None
    return cleaned


def mask_email(email):
    """Return a masked email such as ab••••@gmail.com for safe UI display."""
    if not email or "@" not in email:
        return "your email"
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "•••"
    else:
        masked_local = local[:2] + "•••" + (local[-1] if len(local) > 4 else "")
    return f"{masked_local}@{domain}"


def is_valid_otp_format(code):
    """Ensure submitted OTP codes are strictly 6 ASCII digits."""
    return isinstance(code, str) and bool(OTP_CODE_PATTERN.match(code.strip()))


def hash_otp_code(code, secret_key, challenge_nonce):
    """Create a keyed HMAC-SHA256 digest of an OTP code scoped to one challenge."""
    key = (secret_key or "").encode("utf-8")
    msg = f"{challenge_nonce}:{code.strip()}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_otp_hash(submitted_code, expected_hash, secret_key, challenge_nonce):
    """Constant-time verification of a submitted 6-digit OTP code against its HMAC hash."""
    if not expected_hash or not is_valid_otp_format(submitted_code):
        return False
    candidate = hash_otp_code(submitted_code, secret_key, challenge_nonce)
    return hmac.compare_digest(candidate, expected_hash)


def _get_smtp_config():
    host = _strip_header_crlf(os.environ.get("SMTP_HOST", "smtp.gmail.com") or "smtp.gmail.com")
    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
    except ValueError:
        port = 587
    user = _strip_header_crlf(os.environ.get("SMTP_USER", ""))
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    sender = _strip_header_crlf(os.environ.get("SMTP_FROM", "") or user)
    return host, port, user, password, sender


def is_email_configured():
    """Return True when Gmail/SMTP credentials are configured in environment variables."""
    host, port, user, password, sender = _get_smtp_config()
    return bool(host and port > 0 and user and password and normalize_email(sender))


def get_otp_status():
    """Expose non-sensitive Gmail OTP delivery metadata for /system and /health."""
    configured = is_email_configured()
    return {
        "channel": "Gmail",
        "provider": "Gmail SMTP" if configured else "Simulated Local Email",
        "mode": "Live Gmail" if configured else "Simulated Demo",
        "configured": configured,
    }


def generate_otp_code():
    """Generate a CSPRNG 6-digit OTP code in live mode, or demo code in simulated mode."""
    if is_email_configured():
        return f"{secrets.randbelow(900000) + 100000}"
    return SIMULATED_DEMO_CODE


def send_email_otp(to_email, code, username):
    """
    Send a 6-digit OTP verification code via Gmail SMTP if configured;
    otherwise return a simulated response for local development.
    """
    normalized_to = normalize_email(to_email)
    if not normalized_to:
        return {
            "ok": False,
            "mode": "simulated",
            "masked_email": "",
            "message": "Enter a valid Gmail / email address (e.g. name@gmail.com).",
            "demo_code": None,
        }

    masked = mask_email(normalized_to)
    if not is_email_configured():
        return {
            "ok": True,
            "mode": "simulated",
            "masked_email": masked,
            "message": (
                f"Simulated Gmail OTP ready for {masked}. "
                "Add SMTP_USER and SMTP_PASSWORD (Gmail App Password) to .env for real email delivery."
            ),
            "demo_code": code,
        }

    host, port, user, password, sender = _get_smtp_config()
    safe_username = _strip_header_crlf(username)

    msg = EmailMessage()
    msg["Subject"] = "AI Login Monitor — Your OTP Verification Code"
    msg["From"] = sender
    msg["To"] = normalized_to
    msg.set_content(
        f"Hello {safe_username},\n\n"
        f"Your 6-digit verification code for AI Login Monitor is: {code}\n\n"
        "This code expires in 5 minutes. If you did not try to sign in, please change your password immediately.\n"
    )

    try:
        context = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=context, timeout=12) as server:
                server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=12) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(user, password)
                server.send_message(msg)

        return {
            "ok": True,
            "mode": "live",
            "masked_email": masked,
            "message": f"A 6-digit verification code was sent to {masked} via Gmail.",
            "demo_code": None,
        }
    except smtplib.SMTPAuthenticationError:
        return {
            "ok": False,
            "mode": "live",
            "masked_email": masked,
            "message": "Gmail SMTP authentication failed. Verify SMTP_USER and your 16-character Gmail App Password.",
            "demo_code": None,
        }
    except Exception:
        return {
            "ok": False,
            "mode": "live",
            "masked_email": masked,
            "message": "Unable to send the verification email right now. Please try again.",
            "demo_code": None,
        }
