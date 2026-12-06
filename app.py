import os
from dotenv import load_dotenv
from flask import Flask
from models import db

load_dotenv()


def create_app():
    app = Flask(__name__)

    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)

    @app.route("/")
    def home():
        return "AI-Powered Login Monitor is Running!"

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)