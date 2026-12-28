from flask import Blueprint, current_app, redirect, render_template, send_from_directory, url_for
from app.auth.services import get_current_user

pages_bp = Blueprint("pages", __name__)


@pages_bp.get("/sw.js")
def service_worker():
    return send_from_directory(current_app.static_folder, "sw.js", mimetype="application/javascript")


@pages_bp.get("/")
def index():
    return render_template("index.html", user=get_current_user())


@pages_bp.get("/pad/<pad_id>")
def editor(pad_id: str):
    return render_template("editor.html", pad_id=pad_id, user=get_current_user())


@pages_bp.get("/dashboard")
def dashboard():
    user = get_current_user()
    if not user:
        return redirect(url_for("pages.login_page"))
    return render_template("dashboard.html", user=user)


@pages_bp.get("/login")
def login_page():
    user = get_current_user()
    if user:
        return redirect(url_for("pages.dashboard"))
    return render_template("login.html", user=None)


@pages_bp.get("/register")
def register_page():
    user = get_current_user()
    if user:
        return redirect(url_for("pages.dashboard"))
    return render_template("register.html", user=None)


@pages_bp.get("/settings")
def settings_page():
    user = get_current_user()
    if not user:
        return redirect(url_for("pages.login_page"))
    return render_template("settings.html", user=user)
