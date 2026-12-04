"""AppConfig for audit app."""

from __future__ import annotations

from django.apps import AppConfig


class AuditConfig(AppConfig):
    """Audit app configuration."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "audit"
