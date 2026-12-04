"""Gate pass lifecycle, visitor PII privacy, ownership checks, and atomic gate scans."""

from __future__ import annotations

import hmac
import re
import secrets
import sqlite3
from collections.abc import Mapping
from typing import Any

from app.db import immediate_transaction, parse_utc_iso, to_utc_iso, utc_now, utc_now_iso
from app.services.audit_service import record_audit_log
from app.services.qr_service import (
    QRVerificationError,
    build_qr_token,
    generate_qr_nonce,
    render_qr_data_uri,
    render_qr_svg,
    verify_qr_token,
)

STATUS_PENDING = "PENDING"
STATUS_APPROVED = "APPROVED"
STATUS_REJECTED = "REJECTED"
STATUS_CHECKED_IN = "CHECKED_IN"
STATUS_CHECKED_OUT = "CHECKED_OUT"
STATUS_CANCELLED = "CANCELLED"
STATUS_EXPIRED = "EXPIRED"

ALL_STATUSES = frozenset(
    {
        STATUS_PENDING,
        STATUS_APPROVED,
        STATUS_REJECTED,
        STATUS_CHECKED_IN,
        STATUS_CHECKED_OUT,
        STATUS_CANCELLED,
        STATUS_EXPIRED,
    }
)

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    STATUS_PENDING: frozenset(
        {STATUS_APPROVED, STATUS_REJECTED, STATUS_CANCELLED, STATUS_EXPIRED}
    ),
    STATUS_APPROVED: frozenset({STATUS_CHECKED_IN, STATUS_CANCELLED, STATUS_EXPIRED}),
    STATUS_CHECKED_IN: frozenset({STATUS_CHECKED_OUT}),
    STATUS_REJECTED: frozenset(),
    STATUS_CHECKED_OUT: frozenset(),
    STATUS_CANCELLED: frozenset(),
    STATUS_EXPIRED: frozenset(),
}

ALLOWED_ID_TYPES = frozenset(
    {"NATIONAL_ID", "PASSPORT", "DRIVERS_LICENSE", "COMPANY_ID", "OTHER"}
)
_ID_LAST4_PATTERN = re.compile(r"^[A-Za-z0-9]{1,4}$")

_PASS_JOIN_SELECT = """
SELECT gp.*,
       v.user_id         AS visitor_user_id,
       v.full_name       AS visitor_name,
       v.email           AS visitor_email,
       v.phone           AS visitor_phone,
       v.company         AS visitor_company,
       v.id_type         AS visitor_id_type,
       v.id_last4        AS visitor_id_last4,
       v.vehicle_number  AS visitor_vehicle_number,
       v.is_blacklisted  AS visitor_is_blacklisted
  FROM gate_passes gp
  JOIN visitors v ON v.id = gp.visitor_id
"""


class PassServiceError(Exception):
    """Base error for gate pass domain operations."""


class ValidationError(PassServiceError):
    """Raised when input data violates business or privacy validation rules."""


class PermissionDeniedError(PassServiceError):
    """Raised when a user lacks permission or ownership for a pass operation."""


class PassNotFoundError(PassServiceError):
    """Raised when the requested visitor or gate pass cannot be found."""


class InvalidStatusTransitionError(PassServiceError):
    """Raised when an operation violates the gate pass state machine."""


class DuplicateScanError(PassServiceError):
    """Raised when a duplicate entry or exit scan is attempted."""


def validate_status_transition(current_status: str, target_status: str) -> None:
    """Enforce legal gate pass status transitions."""
    if current_status not in ALL_STATUSES or target_status not in ALL_STATUSES:
        raise InvalidStatusTransitionError(
            f"Unknown status transition: {current_status} -> {target_status}."
        )
    allowed_targets = ALLOWED_TRANSITIONS[current_status]
    if target_status not in allowed_targets:
        raise InvalidStatusTransitionError(
            f"Cannot transition gate pass from {current_status} to {target_status}."
        )


def sanitize_id_last4(raw_value: str | None) -> str | None:
    """Enforce minimized identity storage (at most 4 alphanumeric characters)."""
    if raw_value is None:
        return None
    cleaned = raw_value.strip()
    if not cleaned:
        return None
    if not _ID_LAST4_PATTERN.match(cleaned):
        raise ValidationError(
            "Only the last 1 to 4 alphanumeric characters of an ID document may be stored."
        )
    return cleaned.upper()


def validate_id_type(id_type: str | None) -> str | None:
    """Validate optional visitor photo ID category."""
    if id_type is None:
        return None
    cleaned = id_type.strip().upper()
    if not cleaned:
        return None
    if cleaned not in ALLOWED_ID_TYPES:
        raise ValidationError(f"Unsupported ID type '{id_type}'.")
    return cleaned


def _require_non_empty(value: str | None, field_name: str, *, max_len: int = 200) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValidationError(f"{field_name} is required.")
    if len(cleaned) > max_len:
        raise ValidationError(f"{field_name} must be at most {max_len} characters.")
    return cleaned


def _normalize_validity_window(valid_from: str, valid_until: str) -> tuple[str, str]:
    """Parse and validate that valid_until is strictly after valid_from."""
    try:
        from_dt = parse_utc_iso(valid_from)
        until_dt = parse_utc_iso(valid_until)
    except (ValueError, TypeError) as exc:
        raise ValidationError("Invalid validity datetime format. Use ISO-8601 UTC.") from exc

    if until_dt <= from_dt:
        raise ValidationError("valid_until must be strictly later than valid_from.")
    return to_utc_iso(from_dt), to_utc_iso(until_dt)


def _generate_unique_pass_code(db: sqlite3.Connection) -> str:
    """Generate a collision-free human-readable gate pass code."""
    year = utc_now().year
    for _ in range(10):
        candidate = f"GP-{year}-{secrets.token_hex(4).upper()}"
        exists = db.execute(
            "SELECT 1 FROM gate_passes WHERE pass_code = ?;",
            (candidate,),
        ).fetchone()
        if exists is None:
            return candidate
    raise PassServiceError("Unable to generate a unique pass code.")


def _fetch_pass_row_by_id(db: sqlite3.Connection, pass_id: int) -> sqlite3.Row | None:
    return db.execute(f"{_PASS_JOIN_SELECT} WHERE gp.id = ?;", (pass_id,)).fetchone()


def _fetch_pass_row_by_code(db: sqlite3.Connection, pass_code: str) -> sqlite3.Row | None:
    return db.execute(
        f"{_PASS_JOIN_SELECT} WHERE gp.pass_code = ?;", (pass_code.strip(),)
    ).fetchone()


def assert_can_access_pass(actor: Mapping[str, Any], pass_row: Mapping[str, Any]) -> None:
    """Ensure visitors can only access their own passes."""
    role = actor.get("role")
    if role in {"admin", "security"}:
        return
    if role == "visitor" and pass_row["visitor_user_id"] == actor.get("id"):
        return
    raise PermissionDeniedError("You do not have permission to access this gate pass.")


def get_visitor_for_user(db: sqlite3.Connection, user_id: int) -> dict[str, Any] | None:
    """Return the visitor profile linked to a registered visitor user account."""
    row = db.execute(
        "SELECT * FROM visitors WHERE user_id = ?;",
        (user_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def create_walkin_visitor(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    full_name: str,
    phone: str,
    email: str | None = None,
    company: str | None = None,
    id_type: str | None = None,
    id_last4: str | None = None,
    vehicle_number: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    """Create a walk-in visitor profile (Admin only) with minimized PII."""
    if actor.get("role") != "admin":
        raise PermissionDeniedError("Only Admins can create walk-in visitor profiles.")

    clean_name = _require_non_empty(full_name, "Visitor full name", max_len=120)
    clean_phone = _require_non_empty(phone, "Visitor phone", max_len=30)
    clean_email = (email or "").strip().lower() or None
    clean_company = (company or "").strip() or None
    clean_id_type = validate_id_type(id_type)
    clean_id_last4 = sanitize_id_last4(id_last4)
    clean_vehicle = (vehicle_number or "").strip().upper() or None
    clean_notes = (notes or "").strip() or None
    now_iso = utc_now_iso()

    with immediate_transaction(db):
        cursor = db.execute(
            """
            INSERT INTO visitors (
                user_id, full_name, email, phone, company,
                id_type, id_last4, vehicle_number, is_blacklisted,
                notes, created_at, updated_at
            )
            VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?);
            """,
            (
                clean_name,
                clean_email,
                clean_phone,
                clean_company,
                clean_id_type,
                clean_id_last4,
                clean_vehicle,
                clean_notes,
                now_iso,
                now_iso,
            ),
        )
        visitor_id = int(cursor.lastrowid)
        record_audit_log(
            db,
            action="VISITOR_CREATED",
            entity_type="visitor",
            entity_id=visitor_id,
            actor_user_id=int(actor["id"]),
            details={"full_name": clean_name, "has_user_account": False},
        )
        row = db.execute("SELECT * FROM visitors WHERE id = ?;", (visitor_id,)).fetchone()
    return dict(row)


def update_visitor_identity_info(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    visitor_id: int,
    id_type: str | None = None,
    id_last4: str | None = None,
    company: str | None = None,
    vehicle_number: str | None = None,
) -> dict[str, Any]:
    """Update non-sensitive visitor metadata (own profile for Visitor, any for Admin)."""
    clean_id_type = validate_id_type(id_type)
    clean_id_last4 = sanitize_id_last4(id_last4)
    clean_company = (company or "").strip() or None
    clean_vehicle = (vehicle_number or "").strip().upper() or None
    now_iso = utc_now_iso()

    with immediate_transaction(db):
        visitor = db.execute("SELECT * FROM visitors WHERE id = ?;", (visitor_id,)).fetchone()
        if visitor is None:
            raise PassNotFoundError("Visitor profile not found.")

        role = actor.get("role")
        if role != "admin" and not (role == "visitor" and visitor["user_id"] == actor.get("id")):
            raise PermissionDeniedError("You cannot modify this visitor profile.")

        db.execute(
            """
            UPDATE visitors
               SET id_type = ?,
                   id_last4 = ?,
                   company = ?,
                   vehicle_number = ?,
                   updated_at = ?
             WHERE id = ?;
            """,
            (clean_id_type, clean_id_last4, clean_company, clean_vehicle, now_iso, visitor_id),
        )
        record_audit_log(
            db,
            action="VISITOR_UPDATED",
            entity_type="visitor",
            entity_id=visitor_id,
            actor_user_id=int(actor["id"]),
            details={"id_type": clean_id_type, "has_id_last4": bool(clean_id_last4)},
        )
        updated = db.execute("SELECT * FROM visitors WHERE id = ?;", (visitor_id,)).fetchone()
    return dict(updated)


def set_visitor_blacklist(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    visitor_id: int,
    blacklisted: bool,
    reason: str | None = None,
) -> dict[str, Any]:
    """Toggle a visitor's blacklist status (Admin only)."""
    if actor.get("role") != "admin":
        raise PermissionDeniedError("Only Admins can update visitor blacklist status.")

    flag = 1 if blacklisted else 0
    now_iso = utc_now_iso()

    with immediate_transaction(db):
        visitor = db.execute("SELECT * FROM visitors WHERE id = ?;", (visitor_id,)).fetchone()
        if visitor is None:
            raise PassNotFoundError("Visitor profile not found.")

        db.execute(
            "UPDATE visitors SET is_blacklisted = ?, updated_at = ? WHERE id = ?;",
            (flag, now_iso, visitor_id),
        )
        record_audit_log(
            db,
            action="VISITOR_BLACKLISTED" if blacklisted else "VISITOR_UNBLACKLISTED",
            entity_type="visitor",
            entity_id=visitor_id,
            actor_user_id=int(actor["id"]),
            details={"reason": (reason or "").strip() or None},
        )
        updated = db.execute("SELECT * FROM visitors WHERE id = ?;", (visitor_id,)).fetchone()
    return dict(updated)


def create_gate_pass(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    visitor_id: int,
    host_name: str,
    host_department: str,
    purpose: str,
    valid_from: str,
    valid_until: str,
    auto_approve: bool = False,
) -> dict[str, Any]:
    """Create a new gate pass request (Visitors own passes only; Admin any visitor)."""
    role = actor.get("role")
    if role not in {"admin", "visitor"}:
        raise PermissionDeniedError("Only Visitors or Admins can create gate passes.")
    if auto_approve and role != "admin":
        raise PermissionDeniedError("Only Admins can auto-approve a gate pass.")

    clean_host = _require_non_empty(host_name, "Host name", max_len=120)
    clean_dept = _require_non_empty(host_department, "Host department", max_len=100)
    clean_purpose = _require_non_empty(purpose, "Visit purpose", max_len=250)
    norm_from, norm_until = _normalize_validity_window(valid_from, valid_until)

    visitor = db.execute("SELECT * FROM visitors WHERE id = ?;", (visitor_id,)).fetchone()
    if visitor is None:
        raise PassNotFoundError("Visitor profile not found.")
    if role == "visitor" and visitor["user_id"] != actor.get("id"):
        raise PermissionDeniedError("Visitors can only request passes for themselves.")

    if visitor["is_blacklisted"] == 1:
        record_audit_log(
            db,
            action="PASS_BLOCKED_BLACKLISTED",
            entity_type="visitor",
            entity_id=visitor_id,
            actor_user_id=int(actor["id"]),
        )
        raise ValidationError("This visitor is blacklisted and cannot be issued a gate pass.")

    now_iso = utc_now_iso()
    if auto_approve and norm_until <= now_iso:
        raise ValidationError("Cannot approve a gate pass whose validity window has already ended.")

    status = STATUS_APPROVED if auto_approve else STATUS_PENDING
    approved_by = int(actor["id"]) if auto_approve else None
    decided_at = now_iso if auto_approve else None
    qr_nonce = generate_qr_nonce()

    with immediate_transaction(db):
        pass_code = _generate_unique_pass_code(db)
        cursor = db.execute(
            """
            INSERT INTO gate_passes (
                pass_code, visitor_id, requested_by_user_id, approved_by_user_id,
                host_name, host_department, purpose, status,
                valid_from, valid_until, qr_nonce, decided_at,
                scan_version, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?);
            """,
            (
                pass_code,
                visitor_id,
                int(actor["id"]),
                approved_by,
                clean_host,
                clean_dept,
                clean_purpose,
                status,
                norm_from,
                norm_until,
                qr_nonce,
                decided_at,
                now_iso,
                now_iso,
            ),
        )
        pass_id = int(cursor.lastrowid)
        record_audit_log(
            db,
            action="PASS_CREATED",
            entity_type="gate_pass",
            entity_id=pass_id,
            actor_user_id=int(actor["id"]),
            gate_pass_id=pass_id,
            details={"pass_code": pass_code, "status": status},
        )
        if auto_approve:
            record_audit_log(
                db,
                action="PASS_APPROVED",
                entity_type="gate_pass",
                entity_id=pass_id,
                actor_user_id=int(actor["id"]),
                gate_pass_id=pass_id,
                details={"pass_code": pass_code, "auto_approved": True},
            )
        row = _fetch_pass_row_by_id(db, pass_id)
    return dict(row)


def get_pass_for_user(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    pass_id: int,
) -> dict[str, Any]:
    """Fetch a single gate pass while enforcing visitor ownership boundaries."""
    row = _fetch_pass_row_by_id(db, pass_id)
    if row is None:
        raise PassNotFoundError("Gate pass not found.")
    assert_can_access_pass(actor, row)
    return dict(row)


def list_passes_for_user(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    status: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """List gate passes scoped strictly by user role and ownership."""
    clauses: list[str] = []
    params: list[Any] = []

    role = actor.get("role")
    if role == "visitor":
        clauses.append("v.user_id = ?")
        params.append(int(actor["id"]))
    elif role not in {"admin", "security"}:
        raise PermissionDeniedError("Unauthorized role.")

    if status:
        clean_status = status.strip().upper()
        if clean_status not in ALL_STATUSES:
            raise ValidationError(f"Unknown pass status filter '{status}'.")
        clauses.append("gp.status = ?")
        params.append(clean_status)

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        clauses.append(
            "(gp.pass_code LIKE ? OR v.full_name LIKE ? OR v.phone LIKE ? OR gp.host_name LIKE ?)"
        )
        params.extend([pattern, pattern, pattern, pattern])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    params.extend([safe_limit, safe_offset])

    rows = db.execute(
        f"""
        {_PASS_JOIN_SELECT}
        {where_sql}
        ORDER BY gp.id DESC
        LIMIT ? OFFSET ?;
        """,
        tuple(params),
    ).fetchall()
    return [dict(row) for row in rows]


def expire_stale_passes(
    db: sqlite3.Connection,
    *,
    actor_user_id: int | None = None,
) -> int:
    """Transition PENDING/APPROVED passes past valid_until to EXPIRED with audit logs."""
    now_iso = utc_now_iso()
    with immediate_transaction(db):
        stale = db.execute(
            """
            SELECT id, pass_code, status
              FROM gate_passes
             WHERE status IN ('PENDING', 'APPROVED')
               AND valid_until < ?;
            """,
            (now_iso,),
        ).fetchall()
        if not stale:
            return 0

        count = 0
        for row in stale:
            validate_status_transition(row["status"], STATUS_EXPIRED)
            cur = db.execute(
                """
                UPDATE gate_passes
                   SET status = 'EXPIRED',
                       scan_version = scan_version + 1,
                       updated_at = ?
                 WHERE id = ? AND status IN ('PENDING', 'APPROVED') AND valid_until < ?;
                """,
                (now_iso, row["id"], now_iso),
            )
            if cur.rowcount == 1:
                count += 1
                record_audit_log(
                    db,
                    action="PASS_EXPIRED",
                    entity_type="gate_pass",
                    entity_id=int(row["id"]),
                    actor_user_id=actor_user_id,
                    gate_pass_id=int(row["id"]),
                    details={"from_status": row["status"], "pass_code": row["pass_code"]},
                )
        return count


def approve_pass(
    db: sqlite3.Connection,
    *,
    pass_id: int,
    actor: Mapping[str, Any],
) -> dict[str, Any]:
    """Approve a PENDING gate pass (Admin only)."""
    if actor.get("role") != "admin":
        raise PermissionDeniedError("Only Admins can approve gate passes.")

    now_iso = utc_now_iso()
    with immediate_transaction(db):
        row = _fetch_pass_row_by_id(db, pass_id)
        if row is None:
            raise PassNotFoundError("Gate pass not found.")
        if row["visitor_is_blacklisted"] == 1:
            raise ValidationError("Cannot approve a pass for a blacklisted visitor.")
        validate_status_transition(row["status"], STATUS_APPROVED)
        if row["valid_until"] <= now_iso:
            raise ValidationError("Cannot approve an already expired validity window.")

        cur = db.execute(
            """
            UPDATE gate_passes
               SET status = 'APPROVED',
                   approved_by_user_id = ?,
                   decided_at = ?,
                   decision_reason = NULL,
                   scan_version = scan_version + 1,
                   updated_at = ?
             WHERE id = ? AND status = 'PENDING';
            """,
            (int(actor["id"]), now_iso, now_iso, pass_id),
        )
        if cur.rowcount != 1:
            raise InvalidStatusTransitionError("Gate pass state changed concurrently.")

        record_audit_log(
            db,
            action="PASS_APPROVED",
            entity_type="gate_pass",
            entity_id=pass_id,
            actor_user_id=int(actor["id"]),
            gate_pass_id=pass_id,
            details={"pass_code": row["pass_code"]},
        )
        updated = _fetch_pass_row_by_id(db, pass_id)
    return dict(updated)


def reject_pass(
    db: sqlite3.Connection,
    *,
    pass_id: int,
    actor: Mapping[str, Any],
    reason: str,
) -> dict[str, Any]:
    """Reject a PENDING gate pass with a documented reason (Admin only)."""
    if actor.get("role") != "admin":
        raise PermissionDeniedError("Only Admins can reject gate passes.")
    clean_reason = _require_non_empty(reason, "Rejection reason", max_len=250)
    now_iso = utc_now_iso()

    with immediate_transaction(db):
        row = _fetch_pass_row_by_id(db, pass_id)
        if row is None:
            raise PassNotFoundError("Gate pass not found.")
        validate_status_transition(row["status"], STATUS_REJECTED)

        cur = db.execute(
            """
            UPDATE gate_passes
               SET status = 'REJECTED',
                   approved_by_user_id = ?,
                   decision_reason = ?,
                   decided_at = ?,
                   scan_version = scan_version + 1,
                   updated_at = ?
             WHERE id = ? AND status = 'PENDING';
            """,
            (int(actor["id"]), clean_reason, now_iso, now_iso, pass_id),
        )
        if cur.rowcount != 1:
            raise InvalidStatusTransitionError("Gate pass state changed concurrently.")

        record_audit_log(
            db,
            action="PASS_REJECTED",
            entity_type="gate_pass",
            entity_id=pass_id,
            actor_user_id=int(actor["id"]),
            gate_pass_id=pass_id,
            details={"pass_code": row["pass_code"], "reason": clean_reason},
        )
        updated = _fetch_pass_row_by_id(db, pass_id)
    return dict(updated)


def cancel_pass(
    db: sqlite3.Connection,
    *,
    pass_id: int,
    actor: Mapping[str, Any],
    reason: str | None = None,
) -> dict[str, Any]:
    """Cancel a pre-entry pass (Visitor own pre-entry pass, or Admin)."""
    role = actor.get("role")
    if role not in {"admin", "visitor"}:
        raise PermissionDeniedError("Only the pass owner or an Admin can cancel a pass.")

    clean_reason = (reason or "").strip()[:250] or None
    now_iso = utc_now_iso()

    with immediate_transaction(db):
        row = _fetch_pass_row_by_id(db, pass_id)
        if row is None:
            raise PassNotFoundError("Gate pass not found.")
        if role == "visitor" and row["visitor_user_id"] != actor.get("id"):
            raise PermissionDeniedError("Visitors can only cancel their own gate passes.")

        validate_status_transition(row["status"], STATUS_CANCELLED)
        cur = db.execute(
            """
            UPDATE gate_passes
               SET status = 'CANCELLED',
                   cancelled_at = ?,
                   decision_reason = COALESCE(?, decision_reason),
                   scan_version = scan_version + 1,
                   updated_at = ?
             WHERE id = ? AND status IN ('PENDING', 'APPROVED');
            """,
            (now_iso, clean_reason, now_iso, pass_id),
        )
        if cur.rowcount != 1:
            raise InvalidStatusTransitionError("Gate pass state changed concurrently.")

        record_audit_log(
            db,
            action="PASS_CANCELLED",
            entity_type="gate_pass",
            entity_id=pass_id,
            actor_user_id=int(actor["id"]),
            gate_pass_id=pass_id,
            details={
                "pass_code": row["pass_code"],
                "from_status": row["status"],
                "reason": clean_reason,
            },
        )
        updated = _fetch_pass_row_by_id(db, pass_id)
    return dict(updated)


def _build_authorized_qr_token(
    actor: Mapping[str, Any],
    pass_row: Mapping[str, Any],
    *,
    secret_key: str | None = None,
) -> str:
    """Validate pass access/status and build its signed QR token."""
    assert_can_access_pass(actor, pass_row)
    if pass_row["status"] not in {STATUS_APPROVED, STATUS_CHECKED_IN}:
        raise InvalidStatusTransitionError(
            "QR badge is only available for APPROVED or CHECKED_IN passes."
        )
    return build_qr_token(
        pass_row["pass_code"],
        pass_row["qr_nonce"],
        secret_key=secret_key,
    )


def generate_pass_qr_data_uri(
    actor: Mapping[str, Any],
    pass_row: Mapping[str, Any],
    *,
    secret_key: str | None = None,
) -> str:
    """Return a base64 SVG QR badge URI for an authorized user when pass is active."""
    token = _build_authorized_qr_token(actor, pass_row, secret_key=secret_key)
    return render_qr_data_uri(token)


def generate_pass_qr_svg(
    actor: Mapping[str, Any],
    pass_row: Mapping[str, Any],
    *,
    secret_key: str | None = None,
) -> str:
    """Return raw SVG markup for an authorized active pass QR badge."""
    token = _build_authorized_qr_token(actor, pass_row, secret_key=secret_key)
    return render_qr_svg(token)


def _record_failed_scan(
    db: sqlite3.Connection,
    *,
    action: str,
    security_user: Mapping[str, Any],
    gate_pass_id: int | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Persist failed/duplicate scan telemetry in audit_logs outside rolled-back tx."""
    record_audit_log(
        db,
        action=action,
        entity_type="gate_pass",
        entity_id=gate_pass_id,
        actor_user_id=int(security_user["id"]),
        gate_pass_id=gate_pass_id,
        details=details,
    )


def _verify_qr_token_against_pass(
    db: sqlite3.Connection,
    *,
    raw_token: str,
    security_user: Mapping[str, Any],
    expected_pass_id: int | None = None,
    secret_key: str | None = None,
) -> sqlite3.Row:
    """Verify QR signature and match against gate_passes.qr_nonce."""
    try:
        parsed = verify_qr_token(raw_token, secret_key=secret_key)
    except QRVerificationError as exc:
        action = (
            "SCAN_REJECTED_TAMPERED"
            if exc.code == "invalid_signature"
            else "SCAN_REJECTED_INVALID"
        )
        _record_failed_scan(
            db,
            action=action,
            security_user=security_user,
            gate_pass_id=expected_pass_id,
            details={"reason": exc.code},
        )
        raise

    row = _fetch_pass_row_by_code(db, parsed.pass_code)
    if row is None:
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_INVALID",
            security_user=security_user,
            gate_pass_id=expected_pass_id,
            details={"reason": "pass_not_found", "pass_code": parsed.pass_code},
        )
        raise PassNotFoundError("Gate pass not found for scanned token.")

    if expected_pass_id is not None and int(row["id"]) != int(expected_pass_id):
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_INVALID",
            security_user=security_user,
            gate_pass_id=expected_pass_id,
            details={"reason": "pass_id_mismatch", "scanned_code": parsed.pass_code},
        )
        raise ValidationError("Scanned QR token does not belong to this gate pass.")

    if not hmac.compare_digest(row["qr_nonce"], parsed.qr_nonce):
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_TAMPERED",
            security_user=security_user,
            gate_pass_id=int(row["id"]),
            details={"reason": "nonce_mismatch", "pass_code": row["pass_code"]},
        )
        raise QRVerificationError("QR token nonce mismatch or revoked.", code="nonce_mismatch")

    return row


def _evaluate_pass_for_gate(
    db: sqlite3.Connection,
    *,
    row: sqlite3.Row,
    security_user: Mapping[str, Any],
) -> dict[str, Any]:
    """Evaluate a pass row at the security checkpoint without mutating entry/exit."""
    pass_id = int(row["id"])
    now_iso = utc_now_iso()

    if row["visitor_is_blacklisted"] == 1:
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_BLACKLISTED",
            security_user=security_user,
            gate_pass_id=pass_id,
            details={"pass_code": row["pass_code"]},
        )
        raise ValidationError("Entry denied: visitor is blacklisted.")

    if row["status"] in {STATUS_PENDING, STATUS_APPROVED} and row["valid_until"] < now_iso:
        expire_stale_passes(db, actor_user_id=int(security_user["id"]))
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_EXPIRED",
            security_user=security_user,
            gate_pass_id=pass_id,
            details={"pass_code": row["pass_code"], "valid_until": row["valid_until"]},
        )
        raise InvalidStatusTransitionError("Gate pass has expired.")

    status = row["status"]
    if status == STATUS_APPROVED:
        if now_iso < row["valid_from"]:
            _record_failed_scan(
                db,
                action="SCAN_REJECTED_NOT_YET_VALID",
                security_user=security_user,
                gate_pass_id=pass_id,
                details={"pass_code": row["pass_code"], "valid_from": row["valid_from"]},
            )
            raise ValidationError(f"Gate pass is not valid until {row['valid_from']}.")
        recommended_action = "check_in"
    elif status == STATUS_CHECKED_IN:
        recommended_action = "check_out"
    elif status == STATUS_CHECKED_OUT:
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_DUPLICATE",
            security_user=security_user,
            gate_pass_id=pass_id,
            details={"pass_code": row["pass_code"], "status": status},
        )
        raise DuplicateScanError(
            f"Pass already checked out at {row['checked_out_at']}."
        )
    else:
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_INVALID_STATUS",
            security_user=security_user,
            gate_pass_id=pass_id,
            details={"pass_code": row["pass_code"], "status": status},
        )
        raise InvalidStatusTransitionError(f"Gate pass is {status} and cannot be used.")

    return {
        "pass": dict(row),
        "recommended_action": recommended_action,
        "is_overstay": status == STATUS_CHECKED_IN and now_iso > row["valid_until"],
    }


def verify_qr_for_gate(
    db: sqlite3.Connection,
    *,
    raw_token: str,
    security_user: Mapping[str, Any],
    secret_key: str | None = None,
) -> dict[str, Any]:
    """Verify a scanned QR token and return pass info + valid next gate action."""
    if security_user.get("role") != "security":
        raise PermissionDeniedError("Only Security personnel can verify passes at the gate.")

    row = _verify_qr_token_against_pass(
        db,
        raw_token=raw_token,
        security_user=security_user,
        secret_key=secret_key,
    )
    return _evaluate_pass_for_gate(db, row=row, security_user=security_user)


def lookup_pass_by_code_for_security(
    db: sqlite3.Connection,
    *,
    pass_code: str,
    security_user: Mapping[str, Any],
) -> dict[str, Any]:
    """Look up a pass by human-readable pass_code as a read-only gate preview."""
    if security_user.get("role") != "security":
        raise PermissionDeniedError("Only Security personnel can look up passes at the gate.")

    clean_code = (pass_code or "").strip().upper()
    if not clean_code:
        raise ValidationError("Please enter a gate pass code or QR token.")

    row = _fetch_pass_row_by_code(db, clean_code)
    if row is None:
        _record_failed_scan(
            db,
            action="SCAN_REJECTED_INVALID",
            security_user=security_user,
            details={"reason": "manual_code_not_found", "pass_code": clean_code},
        )
        raise PassNotFoundError(f"No gate pass found for code '{clean_code}'.")

    return _evaluate_pass_for_gate(db, row=row, security_user=security_user)


def check_in_pass(
    db: sqlite3.Connection,
    *,
    pass_id: int,
    security_user: Mapping[str, Any],
    raw_qr_token: str | None = None,
    secret_key: str | None = None,
) -> dict[str, Any]:
    """Atomically check in an APPROVED visitor pass and prevent duplicate entry scans."""
    if security_user.get("role") != "security":
        raise PermissionDeniedError("Only Security personnel can record gate check-ins.")

    if raw_qr_token is not None:
        _verify_qr_token_against_pass(
            db,
            raw_token=raw_qr_token,
            security_user=security_user,
            expected_pass_id=pass_id,
            secret_key=secret_key,
        )

    now_iso = utc_now_iso()
    failed_action: str | None = None
    failed_details: dict[str, Any] = {}
    raised_exc: PassServiceError | None = None

    with immediate_transaction(db):
        row = _fetch_pass_row_by_id(db, pass_id)
        if row is None:
            failed_action = "SCAN_REJECTED_INVALID"
            failed_details = {"reason": "pass_not_found"}
            raised_exc = PassNotFoundError("Gate pass not found.")
        elif row["visitor_is_blacklisted"] == 1:
            failed_action = "SCAN_REJECTED_BLACKLISTED"
            failed_details = {"pass_code": row["pass_code"]}
            raised_exc = ValidationError("Entry denied: visitor is blacklisted.")
        elif row["status"] == STATUS_CHECKED_IN:
            failed_action = "SCAN_REJECTED_DUPLICATE"
            failed_details = {
                "pass_code": row["pass_code"],
                "checked_in_at": row["checked_in_at"],
            }
            raised_exc = DuplicateScanError(
                f"Visitor already checked in at {row['checked_in_at']}."
            )
        elif row["status"] == STATUS_CHECKED_OUT:
            failed_action = "SCAN_REJECTED_DUPLICATE"
            failed_details = {
                "pass_code": row["pass_code"],
                "checked_out_at": row["checked_out_at"],
            }
            raised_exc = DuplicateScanError(
                f"Pass already completed checkout at {row['checked_out_at']}."
            )
        elif row["status"] != STATUS_APPROVED:
            failed_action = "SCAN_REJECTED_INVALID_STATUS"
            failed_details = {"pass_code": row["pass_code"], "status": row["status"]}
            raised_exc = InvalidStatusTransitionError(
                f"Cannot check in pass with status {row['status']}."
            )
        elif now_iso < row["valid_from"]:
            failed_action = "SCAN_REJECTED_NOT_YET_VALID"
            failed_details = {"pass_code": row["pass_code"], "valid_from": row["valid_from"]}
            raised_exc = ValidationError(f"Gate pass is not valid until {row['valid_from']}.")
        elif now_iso > row["valid_until"]:
            db.execute(
                """
                UPDATE gate_passes
                   SET status = 'EXPIRED',
                       scan_version = scan_version + 1,
                       updated_at = ?
                 WHERE id = ? AND status = 'APPROVED';
                """,
                (now_iso, pass_id),
            )
            record_audit_log(
                db,
                action="PASS_EXPIRED",
                entity_type="gate_pass",
                entity_id=pass_id,
                actor_user_id=int(security_user["id"]),
                gate_pass_id=pass_id,
                details={"pass_code": row["pass_code"]},
            )
            failed_action = "SCAN_REJECTED_EXPIRED"
            failed_details = {"pass_code": row["pass_code"], "valid_until": row["valid_until"]}
            raised_exc = InvalidStatusTransitionError("Gate pass has expired.")
        else:
            validate_status_transition(row["status"], STATUS_CHECKED_IN)
            cur = db.execute(
                """
                UPDATE gate_passes
                   SET status = 'CHECKED_IN',
                       checked_in_at = ?,
                       checked_in_by_user_id = ?,
                       scan_version = scan_version + 1,
                       updated_at = ?
                 WHERE id = ?
                   AND status = 'APPROVED'
                   AND checked_in_at IS NULL
                   AND valid_from <= ?
                   AND valid_until >= ?;
                """,
                (now_iso, int(security_user["id"]), now_iso, pass_id, now_iso, now_iso),
            )
            if cur.rowcount != 1:
                failed_action = "SCAN_REJECTED_DUPLICATE"
                failed_details = {"pass_code": row["pass_code"], "reason": "concurrent_update"}
                raised_exc = DuplicateScanError("Duplicate or concurrent check-in rejected.")
            else:
                record_audit_log(
                    db,
                    action="PASS_CHECKED_IN",
                    entity_type="gate_pass",
                    entity_id=pass_id,
                    actor_user_id=int(security_user["id"]),
                    gate_pass_id=pass_id,
                    details={"pass_code": row["pass_code"], "checked_in_at": now_iso},
                )
                updated = _fetch_pass_row_by_id(db, pass_id)
                return dict(updated)

    if failed_action is not None and raised_exc is not None:
        _record_failed_scan(
            db,
            action=failed_action,
            security_user=security_user,
            gate_pass_id=pass_id if row is not None else None,
            details=failed_details,
        )
        raise raised_exc

    raise PassServiceError("Unexpected check-in state.")


def check_out_pass(
    db: sqlite3.Connection,
    *,
    pass_id: int,
    security_user: Mapping[str, Any],
    raw_qr_token: str | None = None,
    secret_key: str | None = None,
) -> dict[str, Any]:
    """Atomically check out a CHECKED_IN visitor pass and prevent duplicate exit scans."""
    if security_user.get("role") != "security":
        raise PermissionDeniedError("Only Security personnel can record gate check-outs.")

    if raw_qr_token is not None:
        _verify_qr_token_against_pass(
            db,
            raw_token=raw_qr_token,
            security_user=security_user,
            expected_pass_id=pass_id,
            secret_key=secret_key,
        )

    now_iso = utc_now_iso()
    failed_action: str | None = None
    failed_details: dict[str, Any] = {}
    raised_exc: PassServiceError | None = None

    with immediate_transaction(db):
        row = _fetch_pass_row_by_id(db, pass_id)
        if row is None:
            failed_action = "SCAN_REJECTED_INVALID"
            failed_details = {"reason": "pass_not_found"}
            raised_exc = PassNotFoundError("Gate pass not found.")
        elif row["status"] == STATUS_CHECKED_OUT:
            failed_action = "SCAN_REJECTED_DUPLICATE"
            failed_details = {
                "pass_code": row["pass_code"],
                "checked_out_at": row["checked_out_at"],
            }
            raised_exc = DuplicateScanError(
                f"Visitor already checked out at {row['checked_out_at']}."
            )
        elif row["status"] != STATUS_CHECKED_IN:
            failed_action = "SCAN_REJECTED_INVALID_STATUS"
            failed_details = {"pass_code": row["pass_code"], "status": row["status"]}
            raised_exc = InvalidStatusTransitionError(
                f"Cannot check out pass with status {row['status']}."
            )
        else:
            validate_status_transition(row["status"], STATUS_CHECKED_OUT)
            cur = db.execute(
                """
                UPDATE gate_passes
                   SET status = 'CHECKED_OUT',
                       checked_out_at = ?,
                       checked_out_by_user_id = ?,
                       scan_version = scan_version + 1,
                       updated_at = ?
                 WHERE id = ?
                   AND status = 'CHECKED_IN'
                   AND checked_in_at IS NOT NULL
                   AND checked_out_at IS NULL;
                """,
                (now_iso, int(security_user["id"]), now_iso, pass_id),
            )
            if cur.rowcount != 1:
                failed_action = "SCAN_REJECTED_DUPLICATE"
                failed_details = {"pass_code": row["pass_code"], "reason": "concurrent_update"}
                raised_exc = DuplicateScanError("Duplicate or concurrent check-out rejected.")
            else:
                record_audit_log(
                    db,
                    action="PASS_CHECKED_OUT",
                    entity_type="gate_pass",
                    entity_id=pass_id,
                    actor_user_id=int(security_user["id"]),
                    gate_pass_id=pass_id,
                    details={"pass_code": row["pass_code"], "checked_out_at": now_iso},
                )
                updated = _fetch_pass_row_by_id(db, pass_id)
                return dict(updated)

    if failed_action is not None and raised_exc is not None:
        _record_failed_scan(
            db,
            action=failed_action,
            security_user=security_user,
            gate_pass_id=pass_id if row is not None else None,
            details=failed_details,
        )
        raise raised_exc

    raise PassServiceError("Unexpected check-out state.")


def create_walkin_pass(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    full_name: str,
    phone: str,
    host_name: str,
    host_department: str,
    purpose: str,
    valid_from: str,
    valid_until: str,
    email: str | None = None,
    company: str | None = None,
    id_type: str | None = None,
    id_last4: str | None = None,
    vehicle_number: str | None = None,
    notes: str | None = None,
    auto_approve: bool = False,
) -> dict[str, Any]:
    """Atomically create a walk-in visitor profile and gate pass (Admin only)."""
    if actor.get("role") != "admin":
        raise PermissionDeniedError("Only Admins can issue walk-in gate passes.")

    with immediate_transaction(db):
        visitor = create_walkin_visitor(
            db,
            actor=actor,
            full_name=full_name,
            phone=phone,
            email=email,
            company=company,
            id_type=id_type,
            id_last4=id_last4,
            vehicle_number=vehicle_number,
            notes=notes,
        )
        return create_gate_pass(
            db,
            actor=actor,
            visitor_id=int(visitor["id"]),
            host_name=host_name,
            host_department=host_department,
            purpose=purpose,
            valid_from=valid_from,
            valid_until=valid_until,
            auto_approve=auto_approve,
        )


def list_visitors(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    search: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return visitor profiles for Admin management."""
    if actor.get("role") != "admin":
        raise PermissionDeniedError("Only Admins can list all visitor profiles.")

    clauses: list[str] = []
    params: list[Any] = []
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        clauses.append("(full_name LIKE ? OR email LIKE ? OR phone LIKE ? OR company LIKE ?)")
        params.extend([pattern, pattern, pattern, pattern])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    params.extend([safe_limit, safe_offset])

    rows = db.execute(
        f"""
        SELECT *
          FROM visitors
          {where_sql}
         ORDER BY id DESC
         LIMIT ? OFFSET ?;
        """,
        tuple(params),
    ).fetchall()
    return [dict(row) for row in rows]


def get_dashboard_summary(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
) -> dict[str, Any]:
    """Compute role-scoped dashboard metrics and recent passes."""
    expire_stale_passes(db, actor_user_id=actor.get("id"))
    role = actor.get("role")
    now_iso = utc_now_iso()
    today_start_iso = utc_now().strftime("%Y-%m-%dT00:00:00Z")

    if role == "visitor":
        row = db.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN gp.status = 'PENDING' THEN 1 ELSE 0 END), 0) AS pending,
                   COALESCE(SUM(CASE WHEN gp.status = 'APPROVED' THEN 1 ELSE 0 END), 0) AS approved,
                   COALESCE(SUM(CASE WHEN gp.status = 'CHECKED_IN' THEN 1 ELSE 0 END), 0) AS checked_in,
                   COALESCE(SUM(CASE WHEN gp.status = 'CHECKED_OUT' THEN 1 ELSE 0 END), 0) AS checked_out
              FROM gate_passes gp
              JOIN visitors v ON v.id = gp.visitor_id
             WHERE v.user_id = ?;
            """,
            (int(actor["id"]),),
        ).fetchone()
        recent = list_passes_for_user(db, actor=actor, limit=10)
        return {"role": "visitor", "metrics": dict(row), "recent_passes": recent}

    if role == "security":
        row = db.execute(
            """
            SELECT COALESCE(SUM(CASE WHEN status = 'APPROVED' AND valid_until >= ? THEN 1 ELSE 0 END), 0) AS approved_ready,
                   COALESCE(SUM(CASE WHEN status = 'CHECKED_IN' THEN 1 ELSE 0 END), 0) AS checked_in,
                   COALESCE(SUM(CASE WHEN status = 'CHECKED_IN' AND valid_until < ? THEN 1 ELSE 0 END), 0) AS overstay_count,
                   COALESCE(SUM(CASE WHEN status = 'CHECKED_OUT' AND checked_out_at >= ? THEN 1 ELSE 0 END), 0) AS checked_out_today
              FROM gate_passes;
            """,
            (now_iso, now_iso, today_start_iso),
        ).fetchone()
        active_rows = db.execute(
            f"""
            {_PASS_JOIN_SELECT}
            WHERE gp.status IN ('APPROVED', 'CHECKED_IN')
            ORDER BY CASE gp.status WHEN 'CHECKED_IN' THEN 0 ELSE 1 END, gp.valid_from ASC
            LIMIT 25;
            """
        ).fetchall()
        return {
            "role": "security",
            "metrics": dict(row),
            "recent_passes": [dict(r) for r in active_rows],
        }

    if role == "admin":
        pass_row = db.execute(
            """
            SELECT COUNT(*) AS total_passes,
                   COALESCE(SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END), 0) AS pending,
                   COALESCE(SUM(CASE WHEN status = 'APPROVED' THEN 1 ELSE 0 END), 0) AS approved,
                   COALESCE(SUM(CASE WHEN status = 'CHECKED_IN' THEN 1 ELSE 0 END), 0) AS checked_in,
                   COALESCE(SUM(CASE WHEN status = 'CHECKED_IN' AND valid_until < ? THEN 1 ELSE 0 END), 0) AS overstay_count,
                   COALESCE(SUM(CASE WHEN status = 'CHECKED_OUT' THEN 1 ELSE 0 END), 0) AS checked_out
              FROM gate_passes;
            """,
            (now_iso,),
        ).fetchone()
        visitor_row = db.execute(
            """
            SELECT COUNT(*) AS total_visitors,
                   COALESCE(SUM(CASE WHEN is_blacklisted = 1 THEN 1 ELSE 0 END), 0) AS blacklisted_visitors
              FROM visitors;
            """
        ).fetchone()
        metrics = {**dict(pass_row), **dict(visitor_row)}
        recent = list_passes_for_user(db, actor=actor, limit=10)
        return {"role": "admin", "metrics": metrics, "recent_passes": recent}

    raise PermissionDeniedError("Unauthorized role.")


def export_passes_csv_rows(
    db: sqlite3.Connection,
    *,
    actor: Mapping[str, Any],
    status: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch gate pass rows for Admin CSV export and record an audit log entry."""
    if actor.get("role") != "admin":
        raise PermissionDeniedError("Only Admins can export gate pass logs.")

    rows = list_passes_for_user(db, actor=actor, status=status, limit=500)
    record_audit_log(
        db,
        action="PASSES_CSV_EXPORTED",
        entity_type="gate_pass",
        actor_user_id=int(actor["id"]),
        details={"status_filter": status, "row_count": len(rows)},
    )
    return rows
