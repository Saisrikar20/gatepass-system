"""Authentication, visitor self-registration, and profile routes."""

from __future__ import annotations

from urllib.parse import urlsplit

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from app.auth import (
    AuthError,
    DuplicateAccountError,
    authenticate_user,
    create_user_account,
    login_required,
    login_user_session,
    logout_user_session,
)
from app.db import get_db
from app.services.pass_service import (
    PassServiceError,
    get_visitor_for_user,
    update_visitor_identity_info,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


def _is_safe_next_url(target: str | None) -> bool:
    """Allow only local relative redirect paths to prevent open redirects."""
    if not target:
        return False
    if "\\" in target or not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an active user with lockout protection."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("main.dashboard"))

    next_url = request.values.get("next", "")
    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        result = authenticate_user(get_db(), email=email, password=password)
        if result.success and result.user is not None:
            login_user_session(result.user)
            flash(f"Welcome back, {result.user['full_name']}.", "success")
            if _is_safe_next_url(next_url):
                return redirect(next_url)
            return redirect(url_for("main.dashboard"))

        flash(result.message, "error")
        status_code = 423 if result.is_locked else 401
        return render_template("auth/login.html", next_url=next_url, email=email), status_code

    return render_template("auth/login.html", next_url=next_url, email="")


@auth_bp.post("/logout")
@login_required
def logout():
    """Sign out the current user via CSRF-protected POST."""
    logout_user_session(get_db())
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Self-service registration restricted strictly to the visitor role."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "")
        email = request.form.get("email", "")
        phone = request.form.get("phone", "")
        company = request.form.get("company", "")
        password = request.form.get("password", "")

        if (
            "confirm_password" in request.form
            and request.form.get("confirm_password", "") != password
        ):
            flash("Passwords do not match.", "error")
            return (
                render_template(
                    "auth/register.html",
                    full_name=full_name,
                    email=email,
                    phone=phone,
                    company=company,
                ),
                400,
            )

        try:
            create_user_account(
                get_db(),
                full_name=full_name,
                email=email,
                password=password,
                role="visitor",
                phone=phone,
                audit_action="USER_SELF_REGISTERED",
                visitor_company=company,
            )
        except DuplicateAccountError as exc:
            flash(str(exc), "error")
            return (
                render_template(
                    "auth/register.html",
                    full_name=full_name,
                    email=email,
                    phone=phone,
                    company=company,
                ),
                409,
            )
        except AuthError as exc:
            flash(str(exc), "error")
            return (
                render_template(
                    "auth/register.html",
                    full_name=full_name,
                    email=email,
                    phone=phone,
                    company=company,
                ),
                400,
            )

        flash("Visitor account created. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", full_name="", email="", phone="", company="")


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """Display user account details and let visitors manage minimized identity info."""
    db = get_db()
    visitor_profile = (
        get_visitor_for_user(db, int(g.current_user["id"]))
        if g.current_user["role"] == "visitor"
        else None
    )

    if request.method == "POST":
        if g.current_user["role"] != "visitor" or visitor_profile is None:
            abort(403)

        try:
            update_visitor_identity_info(
                db,
                actor=g.current_user,
                visitor_id=int(visitor_profile["id"]),
                id_type=request.form.get("id_type"),
                id_last4=request.form.get("id_last4"),
                company=request.form.get("company"),
                vehicle_number=request.form.get("vehicle_number"),
            )
        except PassServiceError as exc:
            flash(str(exc), "error")
            return render_template("auth/profile.html", visitor_profile=visitor_profile), 400

        flash("Profile updated.", "success")
        return redirect(url_for("auth.profile"))

    return render_template("auth/profile.html", visitor_profile=visitor_profile)
