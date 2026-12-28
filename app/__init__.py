from flask import Flask
from app.config import Config
from app.extensions import db, migrate, socketio
from app.security.csrf import get_csrf_token, verify_csrf_request


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    migrate.init_app(app, db)
    socketio_kwargs = {}
    if app.config.get("REDIS_URL"):
        socketio_kwargs["message_queue"] = app.config["REDIS_URL"]
    socketio.init_app(app, **socketio_kwargs)

    # Register models for Flask-Migrate discovery
    from app import models  # noqa: F401

    # Register blueprints
    from app.auth.routes import auth_bp
    from app.pads.routes import pads_bp
    from app.sharing.routes import sharing_bp
    from app.pages import pages_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(pads_bp)
    app.register_blueprint(sharing_bp)
    app.register_blueprint(pages_bp)

    # Register Socket.IO event handlers
    from app.collaboration import events  # noqa: F401

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": get_csrf_token}

    @app.before_request
    def csrf_protect():
        return verify_csrf_request()

    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.socket.io https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://esm.sh https://unpkg.com; "
            "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "connect-src 'self' ws: wss: https://esm.sh https://unpkg.com; "
            "img-src 'self' data: blob:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'self'",
        )
        return response

    return app
