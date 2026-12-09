"""AppConfig for accounts app and SQLite connection hardening."""

from __future__ import annotations

from pathlib import Path

from django.apps import AppConfig


def _configure_sqlite_connection(sender, connection, **kwargs) -> None:
    """Enforce busy_timeout, foreign_keys, and WAL mode on SQLite connections."""
    if connection.vendor != "sqlite":
        return

    raw_name = str(connection.settings_dict.get("NAME") or "")
    is_memory = not raw_name or raw_name == ":memory:" or "mode=memory" in raw_name
    if not is_memory:
        db_path = Path(raw_name).resolve()
        if db_path.name == "gatepass.db":
            raise RuntimeError(
                "Refusing to connect Django to the Flask database (instance/gatepass.db)."
            )
        db_path.parent.mkdir(parents=True, exist_ok=True)

    with connection.cursor() as cursor:
        cursor.execute("PRAGMA busy_timeout = 5000;")
        cursor.execute("PRAGMA foreign_keys = ON;")
        if not is_memory:
            row = cursor.execute("PRAGMA journal_mode;").fetchone()
            if row and str(row[0]).lower() != "wal":
                cursor.execute("PRAGMA journal_mode = WAL;")


class AccountsConfig(AppConfig):
    """Accounts app configuration."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "accounts"

    def ready(self) -> None:
        from django.db.backends.signals import connection_created

        connection_created.connect(
            _configure_sqlite_connection,
            dispatch_uid="gatepass_sqlite_pragmas",
        )
