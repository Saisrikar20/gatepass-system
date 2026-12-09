"""Enforce append-only audit_logs at the SQLite database engine level."""

from __future__ import annotations

from django.db import migrations


class Migration(migrations.Migration):
    """Create BEFORE UPDATE and BEFORE DELETE triggers on audit_logs."""

    dependencies = [
        ("audit", "0001_initial"),
    ]

    operations = [
        migrations.RunSQL(
            sql="""
            CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_update
            BEFORE UPDATE ON audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE is forbidden');
            END;
            """,
            reverse_sql="DROP TRIGGER IF EXISTS prevent_audit_logs_update;",
        ),
        migrations.RunSQL(
            sql="""
            CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_delete
            BEFORE DELETE ON audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE is forbidden');
            END;
            """,
            reverse_sql="DROP TRIGGER IF EXISTS prevent_audit_logs_delete;",
        ),
    ]
