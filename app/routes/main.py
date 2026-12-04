"""Main entry and role-scoped dashboard routes."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, url_for

from app.auth import login_required
from app.db import get_db
from app.services.pass_service import get_dashboard_summary

main_bp = Blueprint("main", __name__)


@main_bp.get("/")
def index():
    """Route visitors to login or their authenticated dashboard."""
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("auth.login"))
    return redirect(url_for("main.dashboard"))


@main_bp.get("/dashboard")
@login_required
def dashboard():
    """Render the role-scoped operational dashboard."""
    summary = get_dashboard_summary(get_db(), actor=g.current_user)
    return render_template("dashboard/index.html", summary=summary)
