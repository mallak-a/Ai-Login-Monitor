"""
Initialize database tables and safely apply lightweight schema updates
for AI anomaly detection & adaptive auto-response columns.
"""

from sqlalchemy import inspect, text
from app import app
from models import db


def ensure_ai_columns():
    """Add ai_explanation, action_taken, users.phone_number, and normalize legacy risk_score values."""
    inspector = inspect(db.engine)
    table_names = set(inspector.get_table_names())

    if "users" in table_names:
        user_columns = {col["name"]: col for col in inspector.get_columns("users")}
        if "email" not in user_columns:
            db.session.execute(
                text("ALTER TABLE users ADD COLUMN email VARCHAR(120)")
            )
            db.session.commit()
            print("Added column: users.email")
        if "phone_number" not in user_columns:
            db.session.execute(
                text("ALTER TABLE users ADD COLUMN phone_number VARCHAR(20)")
            )
            db.session.commit()
            print("Added column: users.phone_number")

    if "login_attempts" not in table_names:
        return

    columns = {col["name"]: col for col in inspector.get_columns("login_attempts")}

    if "ai_explanation" not in columns:
        db.session.execute(
            text("ALTER TABLE login_attempts ADD COLUMN ai_explanation TEXT")
        )
        db.session.commit()
        print("Added column: login_attempts.ai_explanation")

    if "action_taken" not in columns:
        db.session.execute(
            text(
                "ALTER TABLE login_attempts ADD COLUMN action_taken VARCHAR(32) DEFAULT 'Allowed'"
            )
        )
        db.session.commit()
        print("Added column: login_attempts.action_taken")

    if "prediction" not in columns:
        db.session.execute(
            text("ALTER TABLE login_attempts ADD COLUMN prediction VARCHAR(20)")
        )
        db.session.commit()
        print("Added column: login_attempts.prediction")

    if "risk_score" not in columns:
        db.session.execute(
            text("ALTER TABLE login_attempts ADD COLUMN risk_score INTEGER DEFAULT 0")
        )
        db.session.commit()
        print("Added column: login_attempts.risk_score")
    else:
        col_type = str(columns["risk_score"]["type"]).lower()
        if any(t in col_type for t in ("float", "double", "real", "numeric")):
            db.session.execute(
                text(
                    """
                    UPDATE login_attempts
                    SET risk_score = ROUND(risk_score * 100)
                    WHERE risk_score IS NOT NULL AND risk_score <= 1
                    """
                )
            )
            if db.engine.dialect.name == "postgresql":
                db.session.execute(
                    text(
                        """
                        ALTER TABLE login_attempts
                        ALTER COLUMN risk_score TYPE INTEGER
                        USING ROUND(COALESCE(risk_score, 0))::INTEGER
                        """
                    )
                )
            db.session.commit()
            print("Migrated column: login_attempts.risk_score to INTEGER (0-100)")


with app.app_context():
    db.create_all()
    ensure_ai_columns()
    print("Tables created and adaptive AI schema verified successfully!")
