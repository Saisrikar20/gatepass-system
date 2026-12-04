"""AppConfig for passes app."""

from __future__ import annotations

from django.apps import AppConfig


class PassesConfig(AppConfig):
    """Passes app configuration."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "passes"
