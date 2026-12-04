"""Blueprint registration for GatePassPro."""

from __future__ import annotations

from flask import Flask

from app.routes.admin_routes import admin_bp
from app.routes.auth_routes import auth_bp
from app.routes.main import main_bp
from app.routes.pass_routes import passes_bp


def register_blueprints(app: Flask) -> None:
    """Register all application Blueprints."""
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(passes_bp)
    app.register_blueprint(admin_bp)
