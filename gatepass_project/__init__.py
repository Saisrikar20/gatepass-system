"""GatePassPro Django project package."""

from __future__ import annotations

import os
from pathlib import Path

VALID_APP_ENVS = frozenset({"development", "testing", "production"})


def load_project_dotenv() -> None:
    """Load .env from repository root if python-dotenv is installed."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(Path(__file__).resolve().parent.parent / ".env")


def resolve_settings_module() -> str:
    """Return the Django settings module selected by APP_ENV."""
    load_project_dotenv()
    env_name = os.getenv("APP_ENV", "development").strip().lower()
    if env_name not in VALID_APP_ENVS:
        valid = ", ".join(sorted(VALID_APP_ENVS))
        raise ValueError(f"Invalid APP_ENV '{env_name}'. Expected one of: {valid}")
    return f"gatepass_project.settings.{env_name}"
