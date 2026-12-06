
import os
from dotenv import load_dotenv
from flask import Flask, render_template, request
from werkzeug.security import check_password_hash
from models import db, User, LoginAttempt

load_dotenv()


def create_app():
    app = Flask(__name__)

    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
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
            success=success
        )

        db.session.add(attempt)
        db.session.commit()

        if success:
            return f"Login successful! Welcome, {username}"

        return "Invalid username or password!"

    @app.route("/dashboard")
    def dashboard():
        attempts = LoginAttempt.query.order_by(
            LoginAttempt.timestamp.desc()
        ).limit(20).all()

        return render_template(
            "dashboard.html",
            attempts=attempts
        )
    return app

app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
