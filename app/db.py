"""SQLite database connection management, transactions, and CLI initialization."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import click
from flask import Flask, current_app, g
from flask.cli import with_appcontext

UTC_ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def utc_now() -> datetime:
    """Return the current UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as YYYY-MM-DDTHH:MM:SSZ."""
    return utc_now().strftime(UTC_ISO_FORMAT)


def to_utc_iso(dt: datetime) -> str:
    """Convert a datetime (aware or naive treated as UTC) to canonical UTC ISO string."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime(UTC_ISO_FORMAT)


def parse_utc_iso(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def open_connection(database_path: str) -> sqlite3.Connection:
    """Open a SQLite connection with foreign_keys and busy_timeout enforced."""
    if database_path != ":memory:":
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(
        database_path,
        detect_types=sqlite3.PARSE_DECLTYPES,
        isolation_level=None,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def get_db() -> sqlite3.Connection:
    """Get or create the per-request SQLite database connection."""
    if "db" not in g:
        g.db = open_connection(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    """Close the per-request SQLite connection at the end of app context."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def immediate_transaction(db: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run an atomic serialized write transaction using BEGIN IMMEDIATE.

    Uses SAVEPOINT if a transaction is already active on this connection.
    """
    if db.in_transaction:
        savepoint = "sp_gatepass_nested"
        db.execute(f"SAVEPOINT {savepoint};")
        try:
            yield db
        except BaseException:
            db.execute(f"ROLLBACK TO SAVEPOINT {savepoint};")
            db.execute(f"RELEASE SAVEPOINT {savepoint};")
            raise
        else:
            db.execute(f"RELEASE SAVEPOINT {savepoint};")
        return

    db.execute("BEGIN IMMEDIATE;")
    try:
        yield db
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK;")
        raise
    else:
        if db.in_transaction:
            db.execute("COMMIT;")


def init_db(db: sqlite3.Connection | None = None) -> None:
    """Initialize SQLite WAL journal mode and apply schema.sql."""
    target_db = db if db is not None else get_db()
    target_db.execute("PRAGMA journal_mode = WAL;")
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    target_db.executescript(schema_sql)
    # Re-apply per-connection PRAGMAs after executescript
    target_db.execute("PRAGMA foreign_keys = ON;")
    target_db.execute("PRAGMA busy_timeout = 5000;")


@click.command("init-db")
@with_appcontext
def init_db_command() -> None:
    """Initialize the GatePassPro SQLite database."""
    init_db()
    click.echo(f"Initialized database at {current_app.config['DATABASE_PATH']} (WAL enabled).")


@click.command("seed-admin")
@click.option("--name", default=None, help="Full name for the initial Admin user.")
@click.option("--email", default=None, help="Email address for the initial Admin user.")
@click.option("--password", default=None, help="Password for the initial Admin user.")
@with_appcontext
def seed_admin_command(name: str | None, email: str | None, password: str | None) -> None:
    """Create the initial Admin account only (no Security accounts seeded)."""
    from app.auth import AuthError, create_user_account

    admin_name = (name or os.getenv("ADMIN_NAME") or "").strip()
    if not admin_name:
        admin_name = click.prompt("Admin full name", default="System Administrator").strip()

    admin_email = (email or os.getenv("ADMIN_EMAIL") or "").strip()
    if not admin_email:
        admin_email = click.prompt("Admin email").strip()

    admin_password = password
    if not admin_password:
        admin_password = click.prompt(
            "Admin password",
            hide_input=True,
            confirmation_prompt=True,
        )

    db = get_db()
    existing_admin = db.execute(
        "SELECT id, email FROM users WHERE role = 'admin' LIMIT 1;"
    ).fetchone()
    if existing_admin is not None:
        raise click.ClickException(
            f"An Admin account already exists ({existing_admin['email']}). Aborting without changes."
        )

    try:
        user = create_user_account(
            db,
            full_name=admin_name,
            email=admin_email,
            password=admin_password,
            role="admin",
            audit_action="USER_ADMIN_SEEDED",
        )
    except AuthError as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(f"Created initial Admin account: {user['email']} (id={user['id']}).")


def init_app(app: Flask) -> None:
    """Register database teardown hooks and CLI commands on the Flask app."""
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(seed_admin_command)
