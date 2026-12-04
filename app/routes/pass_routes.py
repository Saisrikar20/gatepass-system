"""Gate pass lifecycle, QR badge rendering, and security verification routes."""

from __future__ import annotations

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for

from app.auth import login_required, role_required
from app.db import get_db
from app.services.audit_service import query_audit_logs
from app.services.pass_service import (
    STATUS_APPROVED,
    STATUS_CHECKED_IN,
    DuplicateScanError,
    InvalidStatusTransitionError,
    PassNotFoundError,
    PassServiceError,
    PermissionDeniedError,
    ValidationError,
    approve_pass,
    cancel_pass,
    check_in_pass,
    check_out_pass,
    create_gate_pass,
    create_walkin_pass,
    expire_stale_passes,
    generate_pass_qr_data_uri,
    generate_pass_qr_svg,
    get_pass_for_user,
    get_visitor_for_user,
    list_passes_for_user,
    list_visitors,
    lookup_pass_by_code_for_security,
    reject_pass,
    verify_qr_for_gate,
)
from app.services.qr_service import QRVerificationError

passes_bp = Blueprint("passes", __name__, url_prefix="/passes")


def _parse_optional_int(raw_value: str | None) -> int | None:
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return None
    try:
        return int(cleaned)
    except ValueError as exc:
        raise ValidationError("Invalid numeric identifier.") from exc


@passes_bp.get("/")
@login_required
def list_passes():
    """List gate passes scoped strictly by authenticated role and ownership."""
    db = get_db()
    expire_stale_passes(db, actor_user_id=int(g.current_user["id"]))

    status_filter = request.args.get("status") or None
    search_query = request.args.get("q") or None
    try:
        passes = list_passes_for_user(
            db,
            actor=g.current_user,
            status=status_filter,
            search=search_query,
        )
    except ValidationError as exc:
        flash(str(exc), "error")
        passes = list_passes_for_user(db, actor=g.current_user)
        status_filter = None

    return render_template(
        "passes/list.html",
        passes=passes,
        status_filter=status_filter or "",
        search_query=search_query or "",
    )


@passes_bp.route("/create", methods=["GET", "POST"])
@role_required("visitor", "admin")
def create_pass():
    """Create a gate pass request (Visitor self-request or Admin walk-in/selected)."""
    db = get_db()
    is_admin = g.current_user["role"] == "admin"
    visitors = list_visitors(db, actor=g.current_user) if is_admin else []

    if request.method == "POST":
        host_name = request.form.get("host_name", "")
        host_department = request.form.get("host_department", "")
        purpose = request.form.get("purpose", "")
        valid_from = request.form.get("valid_from", "")
        valid_until = request.form.get("valid_until", "")

        try:
            if not is_admin:
                visitor = get_visitor_for_user(db, int(g.current_user["id"]))
                if visitor is None:
                    abort(403)
                created = create_gate_pass(
                    db,
                    actor=g.current_user,
                    visitor_id=int(visitor["id"]),
                    host_name=host_name,
                    host_department=host_department,
                    purpose=purpose,
                    valid_from=valid_from,
                    valid_until=valid_until,
                    auto_approve=False,
                )
            else:
                auto_approve = request.form.get("auto_approve") in {"1", "true", "on", "yes"}
                selected_visitor_id = _parse_optional_int(request.form.get("visitor_id"))
                if selected_visitor_id is not None:
                    created = create_gate_pass(
                        db,
                        actor=g.current_user,
                        visitor_id=selected_visitor_id,
                        host_name=host_name,
                        host_department=host_department,
                        purpose=purpose,
                        valid_from=valid_from,
                        valid_until=valid_until,
                        auto_approve=auto_approve,
                    )
                else:
                    created = create_walkin_pass(
                        db,
                        actor=g.current_user,
                        full_name=request.form.get("visitor_name", ""),
                        phone=request.form.get("visitor_phone", ""),
                        email=request.form.get("visitor_email"),
                        company=request.form.get("visitor_company"),
                        id_type=request.form.get("id_type"),
                        id_last4=request.form.get("id_last4"),
                        vehicle_number=request.form.get("vehicle_number"),
                        notes=request.form.get("notes"),
                        host_name=host_name,
                        host_department=host_department,
                        purpose=purpose,
                        valid_from=valid_from,
                        valid_until=valid_until,
                        auto_approve=auto_approve,
                    )
        except PermissionDeniedError:
            abort(403)
        except PassNotFoundError as exc:
            flash(str(exc), "error")
            return render_template("passes/create.html", visitors=visitors, form=request.form), 404
        except PassServiceError as exc:
            flash(str(exc), "error")
            return render_template("passes/create.html", visitors=visitors, form=request.form), 400

        flash(f"Gate pass {created['pass_code']} created ({created['status']}).", "success")
        return redirect(url_for("passes.pass_detail", pass_id=created["id"]))

    return render_template("passes/create.html", visitors=visitors, form={})


@passes_bp.get("/<int:pass_id>")
@login_required
def pass_detail(pass_id: int):
    """Display gate pass details, QR badge (when active), and Admin audit trail."""
    db = get_db()
    expire_stale_passes(db, actor_user_id=int(g.current_user["id"]))

    try:
        pass_data = get_pass_for_user(db, actor=g.current_user, pass_id=pass_id)
    except PassNotFoundError:
        abort(404)
    except PermissionDeniedError:
        abort(403)

    qr_data_uri = None
    if pass_data["status"] in {STATUS_APPROVED, STATUS_CHECKED_IN}:
        qr_data_uri = generate_pass_qr_data_uri(g.current_user, pass_data)

    audit_trail = (
        query_audit_logs(db, gate_pass_id=pass_id, limit=50)
        if g.current_user["role"] == "admin"
        else []
    )
    return render_template(
        "passes/detail.html",
        pass_data=pass_data,
        qr_data_uri=qr_data_uri,
        audit_trail=audit_trail,
    )


@passes_bp.get("/<int:pass_id>/qr.svg")
@login_required
def pass_qr_svg(pass_id: int):
    """Serve the signed QR badge SVG for an authorized active pass."""
    db = get_db()
    expire_stale_passes(db, actor_user_id=int(g.current_user["id"]))

    try:
        pass_data = get_pass_for_user(db, actor=g.current_user, pass_id=pass_id)
        svg_markup = generate_pass_qr_svg(g.current_user, pass_data)
    except PassNotFoundError:
        abort(404)
    except PermissionDeniedError:
        abort(403)
    except InvalidStatusTransitionError as exc:
        return Response(str(exc), status=409, mimetype="text/plain")

    return Response(
        svg_markup,
        mimetype="image/svg+xml",
        headers={"Cache-Control": "no-store"},
    )


@passes_bp.post("/<int:pass_id>/approve")
@role_required("admin")
def approve(pass_id: int):
    """Approve a PENDING gate pass (Admin only)."""
    try:
        updated = approve_pass(get_db(), pass_id=pass_id, actor=g.current_user)
    except PassNotFoundError:
        abort(404)
    except PermissionDeniedError:
        abort(403)
    except PassServiceError as exc:
        flash(str(exc), "error")
        return redirect(url_for("passes.pass_detail", pass_id=pass_id))

    flash(f"Gate pass {updated['pass_code']} approved.", "success")
    return redirect(url_for("passes.pass_detail", pass_id=pass_id))


@passes_bp.post("/<int:pass_id>/reject")
@role_required("admin")
def reject(pass_id: int):
    """Reject a PENDING gate pass with a required reason (Admin only)."""
    reason = request.form.get("reason", "")
    try:
        updated = reject_pass(get_db(), pass_id=pass_id, actor=g.current_user, reason=reason)
    except PassNotFoundError:
        abort(404)
    except PermissionDeniedError:
        abort(403)
    except PassServiceError as exc:
        flash(str(exc), "error")
        return redirect(url_for("passes.pass_detail", pass_id=pass_id))

    flash(f"Gate pass {updated['pass_code']} rejected.", "info")
    return redirect(url_for("passes.pass_detail", pass_id=pass_id))


@passes_bp.post("/<int:pass_id>/cancel")
@role_required("visitor", "admin")
def cancel(pass_id: int):
    """Cancel a pre-entry gate pass (owner Visitor or Admin)."""
    reason = request.form.get("reason")
    try:
        updated = cancel_pass(get_db(), pass_id=pass_id, actor=g.current_user, reason=reason)
    except PassNotFoundError:
        abort(404)
    except PermissionDeniedError:
        abort(403)
    except PassServiceError as exc:
        flash(str(exc), "error")
        return redirect(url_for("passes.pass_detail", pass_id=pass_id))

    flash(f"Gate pass {updated['pass_code']} cancelled.", "info")
    return redirect(url_for("passes.pass_detail", pass_id=pass_id))


@passes_bp.route("/verify", methods=["GET", "POST"])
@role_required("security")
def verify_gate_pass():
    """Verify a QR token or pass code at the gate as a read-only preview."""
    db = get_db()
    raw_token = (request.values.get("qr_token") or "").strip()
    pass_code = (request.values.get("pass_code") or "").strip()

    verification = None
    error_status = 200

    if request.method == "POST" or raw_token or pass_code:
        try:
            if raw_token:
                verification = verify_qr_for_gate(
                    db,
                    raw_token=raw_token,
                    security_user=g.current_user,
                )
            elif pass_code:
                verification = lookup_pass_by_code_for_security(
                    db,
                    pass_code=pass_code,
                    security_user=g.current_user,
                )
            else:
                flash("Scan a QR token or enter a pass code to verify.", "error")
                error_status = 400
        except PermissionDeniedError:
            abort(403)
        except DuplicateScanError as exc:
            flash(str(exc), "error")
            error_status = 409
        except (QRVerificationError, PassNotFoundError, PassServiceError) as exc:
            flash(str(exc), "error")
            error_status = 400

    html = render_template(
        "passes/verify.html",
        verification=verification,
        raw_qr_token=raw_token,
        pass_code=pass_code,
    )
    return Response(html, status=error_status, headers={"Cache-Control": "no-store"})


@passes_bp.post("/<int:pass_id>/check-in")
@role_required("security")
def check_in(pass_id: int):
    """Explicitly confirm and atomically record visitor check-in (Security only)."""
    raw_qr_token = (request.form.get("raw_qr_token") or "").strip() or None
    try:
        updated = check_in_pass(
            get_db(),
            pass_id=pass_id,
            security_user=g.current_user,
            raw_qr_token=raw_qr_token,
        )
    except PassNotFoundError:
        abort(404)
    except PermissionDeniedError:
        abort(403)
    except (DuplicateScanError, QRVerificationError, PassServiceError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("passes.verify_gate_pass"))

    flash(
        f"Checked IN {updated['visitor_name']} ({updated['pass_code']}) at {updated['checked_in_at']}.",
        "success",
    )
    return redirect(url_for("passes.pass_detail", pass_id=pass_id))


@passes_bp.post("/<int:pass_id>/check-out")
@role_required("security")
def check_out(pass_id: int):
    """Explicitly confirm and atomically record visitor check-out (Security only)."""
    raw_qr_token = (request.form.get("raw_qr_token") or "").strip() or None
    try:
        updated = check_out_pass(
            get_db(),
            pass_id=pass_id,
            security_user=g.current_user,
            raw_qr_token=raw_qr_token,
        )
    except PassNotFoundError:
        abort(404)
    except PermissionDeniedError:
        abort(403)
    except (DuplicateScanError, QRVerificationError, PassServiceError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("passes.verify_gate_pass"))

    flash(
        f"Checked OUT {updated['visitor_name']} ({updated['pass_code']}) at {updated['checked_out_at']}.",
        "success",
    )
    return redirect(url_for("passes.pass_detail", pass_id=pass_id))
