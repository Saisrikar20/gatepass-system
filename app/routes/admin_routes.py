"""Administrative management, visitor screening, audit logs, and CSV export routes."""

from __future__ import annotations

import csv
import io

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for

from app.auth import (
    AuthError,
    DuplicateAccountError,
    create_user_account,
    list_users,
    role_required,
    set_user_active_status,
    unlock_user_account,
)
from app.db import get_db
from app.services.audit_service import query_audit_logs
from app.services.pass_service import (
    PassNotFoundError,
    PassServiceError,
    export_passes_csv_rows,
    list_visitors,
    set_visitor_blacklist,
)

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")
ADMIN_CREATABLE_ROLES = frozenset({"admin", "security"})


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula-injection prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


@admin_bp.get("/visitors")
@role_required("admin")
def visitors_list():
    """View and search registered and walk-in visitor profiles."""
    search_query = request.args.get("q") or ""
    visitors = list_visitors(
        get_db(),
        actor=g.current_user,
        search=search_query or None,
    )
    return render_template("admin/visitors.html", visitors=visitors, search_query=search_query)


@admin_bp.post("/visitors/<int:visitor_id>/blacklist")
@role_required("admin")
def toggle_visitor_blacklist(visitor_id: int):
    """Blacklist or unblacklist a visitor profile with audit logging."""
    blacklisted = request.form.get("blacklisted") in {"1", "true", "on", "yes"}
    reason = request.form.get("reason")
    try:
        updated = set_visitor_blacklist(
            get_db(),
            actor=g.current_user,
            visitor_id=visitor_id,
            blacklisted=blacklisted,
            reason=reason,
        )
    except PassNotFoundError:
        abort(404)
    except PassServiceError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.visitors_list"))

    state_label = "blacklisted" if updated["is_blacklisted"] == 1 else "removed from blacklist"
    flash(f"Visitor {updated['full_name']} {state_label}.", "info")
    return redirect(url_for("admin.visitors_list"))


@admin_bp.route("/users", methods=["GET", "POST"])
@role_required("admin")
def users_list():
    """List user accounts and allow Admins to create Admin or Security accounts."""
    db = get_db()
    role_filter = (request.args.get("role") or "").strip().lower() or None

    if request.method == "POST":
        full_name = request.form.get("full_name", "")
        email = request.form.get("email", "")
        phone = request.form.get("phone", "")
        password = request.form.get("password", "")
        role = (request.form.get("role") or "").strip().lower()

        if role not in ADMIN_CREATABLE_ROLES:
            flash("Only 'admin' and 'security' accounts can be created here.", "error")
            users = list_users(db, role=role_filter)
            return render_template("admin/users.html", users=users, role_filter=role_filter or ""), 400

        if (
            "confirm_password" in request.form
            and request.form.get("confirm_password", "") != password
        ):
            flash("Passwords do not match.", "error")
            users = list_users(db, role=role_filter)
            return render_template("admin/users.html", users=users, role_filter=role_filter or ""), 400

        try:
            created = create_user_account(
                db,
                full_name=full_name,
                email=email,
                password=password,
                role=role,
                phone=phone,
                actor_user_id=int(g.current_user["id"]),
                audit_action="USER_STAFF_CREATED",
            )
        except DuplicateAccountError as exc:
            flash(str(exc), "error")
            users = list_users(db, role=role_filter)
            return render_template("admin/users.html", users=users, role_filter=role_filter or ""), 409
        except AuthError as exc:
            flash(str(exc), "error")
            users = list_users(db, role=role_filter)
            return render_template("admin/users.html", users=users, role_filter=role_filter or ""), 400

        flash(f"Created {created['role']} account for {created['email']}.", "success")
        return redirect(url_for("admin.users_list"))

    try:
        users = list_users(db, role=role_filter)
    except AuthError as exc:
        flash(str(exc), "error")
        users = list_users(db)
        role_filter = None

    return render_template("admin/users.html", users=users, role_filter=role_filter or "")


@admin_bp.post("/users/<int:user_id>/toggle-active")
@role_required("admin")
def toggle_user_active(user_id: int):
    """Enable or disable a user account while protecting self and last active Admin."""
    desired_active = request.form.get("is_active") in {"1", "true", "on", "yes"}
    try:
        updated = set_user_active_status(
            get_db(),
            target_user_id=user_id,
            is_active=desired_active,
            actor=g.current_user,
        )
    except AuthError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.users_list"))

    label = "activated" if updated["is_active"] == 1 else "deactivated"
    flash(f"User {updated['email']} {label}.", "info")
    return redirect(url_for("admin.users_list"))


@admin_bp.post("/users/<int:user_id>/unlock")
@role_required("admin")
def unlock_user(user_id: int):
    """Reset failed login lockouts for a user account (Admin only)."""
    try:
        updated = unlock_user_account(
            get_db(),
            target_user_id=user_id,
            actor=g.current_user,
        )
    except AuthError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.users_list"))

    flash(f"Unlocked account {updated['email']}.", "success")
    return redirect(url_for("admin.users_list"))


@admin_bp.get("/audit-logs")
@role_required("admin")
def audit_logs_view():
    """Browse the append-only security and lifecycle audit log."""
    action_filter = (request.args.get("action") or "").strip() or None
    logs = query_audit_logs(get_db(), action=action_filter, limit=200)
    return render_template(
        "admin/logs.html",
        logs=logs,
        action_filter=action_filter or "",
    )


@admin_bp.get("/passes/export.csv")
@role_required("admin")
def export_passes_csv():
    """Export gate pass history as a formula-safe CSV file."""
    status_filter = (request.args.get("status") or "").strip().upper() or None
    try:
        rows = export_passes_csv_rows(
            get_db(),
            actor=g.current_user,
            status=status_filter,
        )
    except PassServiceError as exc:
        flash(str(exc), "error")
        return redirect(url_for("passes.list_passes"))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "pass_code",
            "status",
            "visitor_name",
            "visitor_phone",
            "visitor_company",
            "host_name",
            "host_department",
            "purpose",
            "valid_from",
            "valid_until",
            "checked_in_at",
            "checked_out_at",
            "created_at",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                _safe_csv_cell(row["pass_code"]),
                _safe_csv_cell(row["status"]),
                _safe_csv_cell(row["visitor_name"]),
                _safe_csv_cell(row["visitor_phone"]),
                _safe_csv_cell(row["visitor_company"]),
                _safe_csv_cell(row["host_name"]),
                _safe_csv_cell(row["host_department"]),
                _safe_csv_cell(row["purpose"]),
                _safe_csv_cell(row["valid_from"]),
                _safe_csv_cell(row["valid_until"]),
                _safe_csv_cell(row["checked_in_at"]),
                _safe_csv_cell(row["checked_out_at"]),
                _safe_csv_cell(row["created_at"]),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="gatepasses_export.csv"',
            "Cache-Control": "no-store",
        },
    )
