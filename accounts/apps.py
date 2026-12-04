"""AppConfig for accounts app."""

from __future__ import annotations

from django.apps import AppConfig


class AccountsConfig(AppConfig):
    """Accounts app configuration (SQLite PRAGMA signal wired in Phase 2)."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "accounts"
