"""Append-only audit logging service for GatePassPro."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from flask import has_request_context, request

from app.db import utc_now_iso

ALLOWED_ENTITY_TYPES = frozenset({"user", "visitor", "gate_pass", "system"})


def _extract_request_metadata(
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[str | None, str | None]:
    """Read client IP and truncated User-Agent when running inside a Flask request."""
    if not has_request_context():
        return ip_address, user_agent[:255] if user_agent else None

    resolved_ip = ip_address if ip_address is not None else request.remote_addr
    raw_ua = user_agent if user_agent is not None else request.headers.get("User-Agent")
    resolved_ua = raw_ua[:255] if raw_ua else None
    return resolved_ip, resolved_ua


def record_audit_log(
    db: sqlite3.Connection,
    *,
    action: str,
    entity_type: str,
    entity_id: int | None = None,
    actor_user_id: int | None = None,
    gate_pass_id: int | None = None,
    details: dict[str, Any] | str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> int:
    """Append an immutable entry to audit_logs and return its row id."""
    clean_action = (action or "").strip()
    if not clean_action:
        raise ValueError("Audit log action must not be empty.")
    if entity_type not in ALLOWED_ENTITY_TYPES:
        raise ValueError(f"Unsupported audit entity_type: {entity_type!r}")

    if isinstance(details, dict):
        serialized_details: str | None = json.dumps(
            details, separators=(",", ":"), sort_keys=True
        )
    elif details is None:
        serialized_details = None
    else:
        serialized_details = str(details)

    resolved_ip, resolved_ua = _extract_request_metadata(ip_address, user_agent)
    cursor = db.execute(
        """
        INSERT INTO audit_logs (
            actor_user_id,
            gate_pass_id,
            action,
            entity_type,
            entity_id,
            details,
            ip_address,
            user_agent,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            actor_user_id,
            gate_pass_id,
            clean_action,
            entity_type,
            entity_id,
            serialized_details,
            resolved_ip,
            resolved_ua,
            utc_now_iso(),
        ),
    )
    return int(cursor.lastrowid)


def query_audit_logs(
    db: sqlite3.Connection,
    *,
    gate_pass_id: int | None = None,
    actor_user_id: int | None = None,
    action: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[sqlite3.Row]:
    """Fetch recent audit logs with optional filters."""
    clauses: list[str] = []
    params: list[Any] = []

    if gate_pass_id is not None:
        clauses.append("a.gate_pass_id = ?")
        params.append(gate_pass_id)
    if actor_user_id is not None:
        clauses.append("a.actor_user_id = ?")
        params.append(actor_user_id)
    if action:
        clauses.append("a.action = ?")
        params.append(action.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    params.extend([safe_limit, safe_offset])

    return db.execute(
        f"""
        SELECT a.*, u.email AS actor_email, u.full_name AS actor_name, gp.pass_code
          FROM audit_logs a
          LEFT JOIN users u ON u.id = a.actor_user_id
          LEFT JOIN gate_passes gp ON gp.id = a.gate_pass_id
          {where_sql}
         ORDER BY a.id DESC
         LIMIT ? OFFSET ?;
        """,
        tuple(params),
    ).fetchall()
