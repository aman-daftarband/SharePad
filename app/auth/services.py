from functools import wraps
from flask import jsonify, session
from app.extensions import db
from app.models.pad import AuditEvent
from app.models.user import User
from app.security.validation import EMAIL_RE, USERNAME_RE


def get_current_user() -> User | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.session.get(User, user_id)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if user is None:
            return jsonify({"error": "Authentication required"}), 401
        return fn(*args, **kwargs)

    return wrapper


def register_user(username: str, email: str, password: str) -> tuple[User | None, str | None]:
    username = (username or "").strip()
    email = (email or "").strip().lower()

    if not USERNAME_RE.match(username):
        return None, "Username must be 3-32 characters (letters, numbers, _, ., -)"
    if not EMAIL_RE.match(email):
        return None, "Invalid email address"
    if not password or len(password) < 8:
        return None, "Password must be at least 8 characters"

    if User.query.filter_by(username=username).first():
        return None, "Username already exists"
    if User.query.filter_by(email=email).first():
        return None, "Email already registered"

    user = User(username=username, email=email)
    user.set_password(password)
    db.session.add(user)
    db.session.flush()
    db.session.add(AuditEvent(user_id=user.id, event_type="user_registered"))
    db.session.commit()
    return user, None


def authenticate_user(identifier: str, password: str) -> User | None:
    identifier = (identifier or "").strip()
    if not identifier or not password:
        return None
    user = User.query.filter(
        (User.username == identifier) | (User.email == identifier.lower())
    ).first()
    if user and user.check_password(password):
        db.session.add(AuditEvent(user_id=user.id, event_type="user_login"))
        db.session.commit()
        return user
    return None
