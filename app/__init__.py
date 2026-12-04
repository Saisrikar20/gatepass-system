"""Flask application factory for GatePassPro."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, Response, jsonify, render_template
from jinja2 import TemplateNotFound

from app import auth, db
from app.routes import register_blueprints
from config import get_config, validate_runtime_config


def _apply_security_headers(response: Response) -> Response:
    """Attach defensive HTTP security headers to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none';",
    )
    return response


def _register_error_handlers(app: Flask) -> None:
    """Register HTTP error handlers with safe fallback when templates are absent."""
    fallback_messages = {
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        500: "Internal Server Error",
    }

    for status_code, message in fallback_messages.items():
        def _handler(_error, *, code: int = status_code, fallback: str = message):
            try:
                return render_template(f"errors/{code}.html"), code
            except TemplateNotFound:
                return Response(fallback, status=code, mimetype="text/plain")

        app.register_error_handler(status_code, _handler)


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the GatePassPro Flask application."""
    app = Flask(__name__, instance_relative_config=True)
    config_cls = get_config(config_name)
    app.config.from_object(config_cls)
    validate_runtime_config(app.config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db_path = app.config["DATABASE_PATH"]
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    auth.init_app(app)
    register_blueprints(app)
    _register_error_handlers(app)
    app.after_request(_apply_security_headers)

    @app.get("/health")
    def health_check():
        return jsonify({"status": "ok", "env": app.config["APP_ENV"]}), 200

    return app
