
from getpass import getpass
from app import app
from models import db, User
from werkzeug.security import generate_password_hash

with app.app_context():
    username = "mallak"
    password = getpass("Enter test password: ")

    user = User.query.filter_by(username=username).first()

    if user:
        user.password_hash = generate_password_hash(password)
        print("Test user password updated!")
    else:
        user = User(
            username=username,
            password_hash=generate_password_hash(password)
        )
        db.session.add(user)
        print("Test user created!")

    db.session.commit()
