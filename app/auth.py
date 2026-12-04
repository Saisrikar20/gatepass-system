"""Authentication, login lockout protection, CSRF validation, and RBAC helpers."""

from __future__ import annotations

import hmac
import re
import secrets
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from functools import wraps
from typing import Any

from flask import (
    Flask,
    abort,
    current_app,
    g,
    redirect,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from app.db import get_db, immediate_transaction, parse_utc_iso, to_utc_iso, utc_now, utc_now_iso
from app.services.audit_service import record_audit_log

ALLOWED_ROLES = frozenset({"admin", "security", "visitor"})
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Used when an unknown email attempts login so password verification time stays uniform.
_DUMMY_PASSWORD_HASH = generate_password_hash("GatePassPro-Dummy-Timing-Guard-Value!")


class AuthError(ValueError):
    """Base error for account creation and authentication validation."""


class PasswordValidationError(AuthError):
    """Raised when a password fails policy checks."""


class DuplicateAccountError(AuthError):
    """Raised when registering an email that already exists."""


@dataclass(frozen=True, slots=True)
class AuthResult:
    """Outcome of an authentication attempt."""

    success: bool
    user: dict[str, Any] | None = None
    message: str = ""
    is_locked: bool = False
    locked_until: str | None = None


def normalize_email(email: str) -> str:
    """Trim whitespace, lowercase, and validate basic email format."""
    cleaned = (email or "").strip().lower()
    if not cleaned or len(cleaned) > 254 or not _EMAIL_PATTERN.match(cleaned):
        raise AuthError("Please enter a valid email address.")
    return cleaned


def validate_password_strength(password: str, *, min_length: int | None = None) -> None:
    """Enforce minimum password policy."""
    required_len = min_length
    if required_len is None:
        required_len = int(current_app.config.get("MIN_PASSWORD_LENGTH", 10))

    if not isinstance(password, str) or not password or password.strip() != password:
        raise PasswordValidationError(
            "Password must not be empty or start/end with whitespace."
        )
    if len(password) < required_len:
        raise PasswordValidationError(
            f"Password must be at least {required_len} characters long."
        )


def create_user_account(
    db: sqlite3.Connection,
    *,
    full_name: str,
    email: str,
    password: str,
    role: str,
    phone: str | None = None,
    actor_user_id: int | None = None,
    audit_action: str = "USER_CREATED",
    visitor_company: str | None = None,
) -> dict[str, Any]:
    """Create a new user account (and linked visitor profile when role == 'visitor')."""
    clean_name = (full_name or "").strip()
    if not clean_name:
        raise AuthError("Full name is required.")

    clean_role = (role or "").strip().lower()
    if clean_role not in ALLOWED_ROLES:
        raise AuthError(f"Invalid role '{role}'.")

    clean_email = normalize_email(email)
    clean_phone = (phone or "").strip() or None
    if clean_role == "visitor" and not clean_phone:
        raise AuthError("Phone number is required for visitor accounts.")

    validate_password_strength(password)
    password_hash = generate_password_hash(password)
    now_iso = utc_now_iso()

    with immediate_transaction(db):
        try:
            cursor = db.execute(
                """
                INSERT INTO users (
                    full_name, email, phone, password_hash, role,
                    is_active, failed_login_attempts, locked_until,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 1, 0, NULL, ?, ?);
                """,
                (clean_name, clean_email, clean_phone, password_hash, clean_role, now_iso, now_iso),
            )
        except sqlite3.IntegrityError as exc:
            raise DuplicateAccountError("An account with this email already exists.") from exc

        user_id = int(cursor.lastrowid)

        if clean_role == "visitor":
            db.execute(
                """
                INSERT INTO visitors (
                    user_id, full_name, email, phone, company,
                    is_blacklisted, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 0, ?, ?);
                """,
                (
                    user_id,
                    clean_name,
                    clean_email,
                    clean_phone,
                    (visitor_company or "").strip() or None,
                    now_iso,
                    now_iso,
                ),
            )

        record_audit_log(
            db,
            action=audit_action,
            entity_type="user",
            entity_id=user_id,
            actor_user_id=actor_user_id if actor_user_id is not None else user_id,
            details={"email": clean_email, "role": clean_role},
        )

        row = db.execute(
            "SELECT id, full_name, email, phone, role, is_active, created_at FROM users WHERE id = ?;",
            (user_id,),
        ).fetchone()
    return dict(row)


def authenticate_user(
    db: sqlite3.Connection,
    *,
    email: str,
    password: str,
    max_attempts: int | None = None,
    lockout_minutes: int | None = None,
) -> AuthResult:
    """Authenticate a user with failed_login_attempts tracking and temporary lockout."""
    try:
        clean_email = normalize_email(email)
    except AuthError:
        check_password_hash(_DUMMY_PASSWORD_HASH, password or "")
        record_audit_log(
            db,
            action="AUTH_LOGIN_FAILED",
            entity_type="user",
            details={"reason": "invalid_email_format"},
        )
        return AuthResult(success=False, message="Invalid email or password.")

    resolved_max = int(
        max_attempts
        if max_attempts is not None
        else current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)
    )
    resolved_lock_mins = int(
        lockout_minutes
        if lockout_minutes is not None
        else current_app.config.get("LOCKOUT_MINUTES", 15)
    )

    now = utc_now()
    now_iso = to_utc_iso(now)

    with immediate_transaction(db):
        user = db.execute(
            "SELECT * FROM users WHERE email = ?;",
            (clean_email,),
        ).fetchone()

        if user is None:
            check_password_hash(_DUMMY_PASSWORD_HASH, password or "")
            record_audit_log(
                db,
                action="AUTH_LOGIN_FAILED",
                entity_type="user",
                details={"email": clean_email, "reason": "unknown_user"},
            )
            return AuthResult(success=False, message="Invalid email or password.")

        user_id = int(user["id"])

        if user["is_active"] != 1:
            check_password_hash(_DUMMY_PASSWORD_HASH, password or "")
            record_audit_log(
                db,
                action="AUTH_LOGIN_FAILED",
                entity_type="user",
                entity_id=user_id,
                actor_user_id=user_id,
                details={"email": clean_email, "reason": "inactive_account"},
            )
            return AuthResult(success=False, message="Invalid email or password.")

        locked_until_raw = user["locked_until"]
        lock_expired = False
        if locked_until_raw:
            locked_until_dt = parse_utc_iso(locked_until_raw)
            if locked_until_dt > now:
                record_audit_log(
                    db,
                    action="AUTH_LOGIN_BLOCKED_LOCKED",
                    entity_type="user",
                    entity_id=user_id,
                    actor_user_id=user_id,
                    details={"locked_until": locked_until_raw},
                )
                return AuthResult(
                    success=False,
                    message="Account temporarily locked due to repeated failed login attempts. Try again later.",
                    is_locked=True,
                    locked_until=locked_until_raw,
                )
            lock_expired = True

        password_ok = bool(password) and check_password_hash(user["password_hash"], password)
        if not password_ok:
            prior_attempts = 0 if lock_expired else int(user["failed_login_attempts"])
            new_attempts = prior_attempts + 1

            if new_attempts >= resolved_max:
                new_locked_until = to_utc_iso(now + timedelta(minutes=resolved_lock_mins))
                db.execute(
                    """
                    UPDATE users
                       SET failed_login_attempts = ?,
                           locked_until = ?,
                           updated_at = ?
                     WHERE id = ?;
                    """,
                    (new_attempts, new_locked_until, now_iso, user_id),
                )
                record_audit_log(
                    db,
                    action="AUTH_ACCOUNT_LOCKED",
                    entity_type="user",
                    entity_id=user_id,
                    actor_user_id=user_id,
                    details={
                        "failed_login_attempts": new_attempts,
                        "locked_until": new_locked_until,
                    },
                )
                return AuthResult(
                    success=False,
                    message="Account temporarily locked due to repeated failed login attempts. Try again later.",
                    is_locked=True,
                    locked_until=new_locked_until,
                )

            db.execute(
                """
                UPDATE users
                   SET failed_login_attempts = ?,
                       locked_until = NULL,
                       updated_at = ?
                 WHERE id = ?;
                """,
                (new_attempts, now_iso, user_id),
            )
            record_audit_log(
                db,
                action="AUTH_LOGIN_FAILED",
                entity_type="user",
                entity_id=user_id,
                actor_user_id=user_id,
                details={"failed_login_attempts": new_attempts},
            )
            return AuthResult(success=False, message="Invalid email or password.")

        db.execute(
            """
            UPDATE users
               SET failed_login_attempts = 0,
                   locked_until = NULL,
                   last_login_at = ?,
                   updated_at = ?
             WHERE id = ?;
            """,
            (now_iso, now_iso, user_id),
        )
        record_audit_log(
            db,
            action="AUTH_LOGIN_SUCCESS",
            entity_type="user",
            entity_id=user_id,
            actor_user_id=user_id,
            details={"role": user["role"]},
        )
        fresh_row = db.execute(
            """
            SELECT id, full_name, email, phone, role, is_active, last_login_at
              FROM users
             WHERE id = ?;
            """,
            (user_id,),
        ).fetchone()

    return AuthResult(success=True, user=dict(fresh_row), message="Login successful.")


def login_user_session(user: dict[str, Any]) -> None:
    """Bind authenticated user to a cleared fresh Flask session."""
    session.clear()
    session["user_id"] = int(user["id"])
    session["role"] = user["role"]
    session.permanent = True
    get_csrf_token()


def logout_user_session(db: sqlite3.Connection | None = None) -> None:
    """Log out current user and clear session state."""
    user_id = session.get("user_id")
    if user_id is not None and db is not None:
        record_audit_log(
            db,
            action="AUTH_LOGOUT",
            entity_type="user",
            entity_id=int(user_id),
            actor_user_id=int(user_id),
        )
    session.clear()


def get_csrf_token() -> str:
    """Return the active per-session CSRF token, creating one if absent."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(submitted_token: str | None) -> bool:
    """Validate submitted CSRF token against session token in constant time."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(expected, submitted_token)


def load_logged_in_user() -> None:
    """Load and validate the current active user for every request."""
    user_id = session.get("user_id")
    if user_id is None:
        g.current_user = None
        return

    db = get_db()
    row = db.execute(
        """
        SELECT id, full_name, email, phone, role, is_active, locked_until
          FROM users
         WHERE id = ? AND is_active = 1;
        """,
        (user_id,),
    ).fetchone()

    if row is None:
        session.clear()
        g.current_user = None
        return

    if row["locked_until"] and parse_utc_iso(row["locked_until"]) > utc_now():
        session.clear()
        g.current_user = None
        return

    g.current_user = dict(row)


def enforce_csrf() -> None:
    """Reject state-changing requests missing a valid CSRF token."""
    if not current_app.config.get("CSRF_ENABLED", True):
        return
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not validate_csrf_token(submitted):
            abort(403)


def _unauthenticated_response():
    """Redirect to auth.login if registered, else return 401."""
    if "auth.login" in current_app.view_functions:
        return redirect(url_for("auth.login", next=request.path))
    abort(401)


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated active user session."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if getattr(g, "current_user", None) is None:
            return _unauthenticated_response()
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require the authenticated user to hold one of the specified roles."""
    allowed = frozenset(roles)
    invalid = allowed - ALLOWED_ROLES
    if invalid:
        raise ValueError(f"Unknown role(s) in role_required: {sorted(invalid)}")

    def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            user = getattr(g, "current_user", None)
            if user is None:
                return _unauthenticated_response()
            if user["role"] not in allowed:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def _count_other_active_admins(db: sqlite3.Connection, exclude_user_id: int) -> int:
    """Count active Admin accounts other than exclude_user_id."""
    row = db.execute(
        """
        SELECT COUNT(*) AS cnt
          FROM users
         WHERE role = 'admin'
           AND is_active = 1
           AND id != ?;
        """,
        (exclude_user_id,),
    ).fetchone()
    return int(row["cnt"]) if row is not None else 0


def _assert_safe_admin_account_mutation(
    db: sqlite3.Connection,
    *,
    target_user: sqlite3.Row,
    actor: Mapping[str, Any],
    would_remove_active_admin: bool,
) -> None:
    """Enforce Admin authorization plus self-protection and last-active-Admin guard."""
    if actor.get("role") != "admin":
        raise AuthError("Only Admins can manage user accounts.")

    target_id = int(target_user["id"])
    actor_id = int(actor["id"])
    if would_remove_active_admin:
        if target_id == actor_id:
            raise AuthError("You cannot disable or demote your own Admin account.")
        if (
            target_user["role"] == "admin"
            and target_user["is_active"] == 1
            and _count_other_active_admins(db, target_id) == 0
        ):
            raise AuthError("Cannot modify the last active Admin account.")


def list_users(
    db: sqlite3.Connection,
    *,
    role: str | None = None,
) -> list[dict[str, Any]]:
    """List user accounts without exposing password hashes."""
    if role:
        clean_role = role.strip().lower()
        if clean_role not in ALLOWED_ROLES:
            raise AuthError(f"Invalid role filter '{role}'.")
        rows = db.execute(
            """
            SELECT id, full_name, email, phone, role, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   created_at, updated_at
              FROM users
             WHERE role = ?
             ORDER BY id DESC;
            """,
            (clean_role,),
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT id, full_name, email, phone, role, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   created_at, updated_at
              FROM users
             ORDER BY id DESC;
            """
        ).fetchall()
    return [dict(row) for row in rows]


def set_user_active_status(
    db: sqlite3.Connection,
    *,
    target_user_id: int,
    is_active: bool,
    actor: Mapping[str, Any],
) -> dict[str, Any]:
    """Activate or deactivate a user account with last-active-Admin protection."""
    if actor.get("role") != "admin":
        raise AuthError("Only Admins can change user account status.")

    new_flag = 1 if is_active else 0
    now_iso = utc_now_iso()

    with immediate_transaction(db):
        target = db.execute("SELECT * FROM users WHERE id = ?;", (target_user_id,)).fetchone()
        if target is None:
            raise AuthError("User account not found.")

        _assert_safe_admin_account_mutation(
            db,
            target_user=target,
            actor=actor,
            would_remove_active_admin=not is_active,
        )

        db.execute(
            "UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?;",
            (new_flag, now_iso, target_user_id),
        )
        record_audit_log(
            db,
            action="USER_ACTIVATED" if is_active else "USER_DEACTIVATED",
            entity_type="user",
            entity_id=target_user_id,
            actor_user_id=int(actor["id"]),
            details={"email": target["email"], "role": target["role"], "is_active": new_flag},
        )
        updated = db.execute(
            """
            SELECT id, full_name, email, phone, role, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   created_at, updated_at
              FROM users
             WHERE id = ?;
            """,
            (target_user_id,),
        ).fetchone()
    return dict(updated)


def unlock_user_account(
    db: sqlite3.Connection,
    *,
    target_user_id: int,
    actor: Mapping[str, Any],
) -> dict[str, Any]:
    """Clear login lockout counters on a user account (Admin only)."""
    if actor.get("role") != "admin":
        raise AuthError("Only Admins can unlock user accounts.")

    now_iso = utc_now_iso()
    with immediate_transaction(db):
        target = db.execute("SELECT * FROM users WHERE id = ?;", (target_user_id,)).fetchone()
        if target is None:
            raise AuthError("User account not found.")

        db.execute(
            """
            UPDATE users
               SET failed_login_attempts = 0,
                   locked_until = NULL,
                   updated_at = ?
             WHERE id = ?;
            """,
            (now_iso, target_user_id),
        )
        record_audit_log(
            db,
            action="USER_UNLOCKED",
            entity_type="user",
            entity_id=target_user_id,
            actor_user_id=int(actor["id"]),
            details={"email": target["email"], "role": target["role"]},
        )
        updated = db.execute(
            """
            SELECT id, full_name, email, phone, role, is_active,
                   failed_login_attempts, locked_until, last_login_at,
                   created_at, updated_at
              FROM users
             WHERE id = ?;
            """,
            (target_user_id,),
        ).fetchone()
    return dict(updated)


def init_app(app: Flask) -> None:
    """Register authentication request hooks and Jinja context helpers."""
    app.before_request(load_logged_in_user)
    app.before_request(enforce_csrf)

    @app.context_processor
    def inject_auth_context() -> dict[str, Any]:
        return {
            "current_user": getattr(g, "current_user", None),
            "csrf_token": get_csrf_token,
        }
