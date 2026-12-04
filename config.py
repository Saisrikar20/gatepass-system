"""Application configuration classes for GatePassPro."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DEV_DEFAULT_SECRET_KEY = "dev-only-insecure-secret-key-change-via-env"
TEST_DEFAULT_SECRET_KEY = "test-only-secret-key-for-automated-tests-32b"


def _resolve_database_path(raw_path: str | None) -> str:
    """Resolve database path relative to project root unless :memory: or absolute."""
    target = (raw_path or "instance/gatepass.db").strip()
    if target == ":memory:":
        return target
    path_obj = Path(target)
    if not path_obj.is_absolute():
        path_obj = BASE_DIR / path_obj
    return str(path_obj)


class BaseConfig:
    """Base configuration shared across environments."""

    APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
    SECRET_KEY = os.getenv("SECRET_KEY", "")
    DATABASE_PATH = _resolve_database_path(os.getenv("DATABASE_PATH"))

    # Cookie & session security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=int(os.getenv("SESSION_LIFETIME_MINUTES", "60"))
    )

    # CSRF & login protection
    CSRF_ENABLED = True
    MAX_FAILED_LOGIN_ATTEMPTS = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
    LOCKOUT_MINUTES = int(os.getenv("LOCKOUT_MINUTES", "15"))
    MIN_PASSWORD_LENGTH = 10

    DEBUG = False
    TESTING = False


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    APP_ENV = "development"
    DEBUG = True
    SECRET_KEY = os.getenv("SECRET_KEY") or DEV_DEFAULT_SECRET_KEY


class TestingConfig(BaseConfig):
    """Automated testing configuration."""

    APP_ENV = "testing"
    TESTING = True
    SECRET_KEY = os.getenv("SECRET_KEY") or TEST_DEFAULT_SECRET_KEY
    DATABASE_PATH = ":memory:"
    CSRF_ENABLED = False


class ProductionConfig(BaseConfig):
    """Hardened production configuration."""

    APP_ENV = "production"
    DEBUG = False
    SESSION_COOKIE_SECURE = True


CONFIG_MAP: dict[str, type[BaseConfig]] = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(config_name: str | None = None) -> type[BaseConfig]:
    """Return the configuration class matching config_name or APP_ENV."""
    env_name = (config_name or os.getenv("APP_ENV", "development")).strip().lower()
    if env_name not in CONFIG_MAP:
        valid = ", ".join(sorted(CONFIG_MAP))
        raise ValueError(f"Invalid APP_ENV '{env_name}'. Expected one of: {valid}")
    return CONFIG_MAP[env_name]


def validate_runtime_config(config: dict) -> None:
    """Reject insecure secret configuration in production mode."""
    if config.get("APP_ENV") == "production":
        secret = config.get("SECRET_KEY") or ""
        if (
            len(secret) < 32
            or secret in {DEV_DEFAULT_SECRET_KEY, TEST_DEFAULT_SECRET_KEY}
            or secret.startswith("replace-with-")
        ):
            raise RuntimeError(
                "Production mode requires a strong SECRET_KEY (>= 32 chars) in .env or environment."
            )
