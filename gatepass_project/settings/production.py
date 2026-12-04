"""Production Django settings with strict secret and host checks."""

from __future__ import annotations

import os

from .base import *  # noqa: F403
from .base import DEV_DEFAULT_SECRET_KEY, TEST_DEFAULT_SECRET_KEY

APP_ENV = "production"
DEBUG = False

SECRET_KEY = os.getenv("SECRET_KEY", "")
if (
    len(SECRET_KEY) < 32
    or SECRET_KEY in {DEV_DEFAULT_SECRET_KEY, TEST_DEFAULT_SECRET_KEY}
    or SECRET_KEY.startswith("replace-with-")
):
    raise RuntimeError(
        "Production mode requires a strong SECRET_KEY (>= 32 chars) in .env or environment."
    )

_raw_hosts = os.getenv("DJANGO_ALLOWED_HOSTS", "")
ALLOWED_HOSTS = [h.strip() for h in _raw_hosts.split(",") if h.strip()]
if not ALLOWED_HOSTS:
    raise RuntimeError("Production mode requires DJANGO_ALLOWED_HOSTS to be configured.")

SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
