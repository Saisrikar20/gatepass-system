"""Automated testing Django settings."""

from __future__ import annotations

import os

from .base import *  # noqa: F403
from .base import TEST_DEFAULT_SECRET_KEY

APP_ENV = "testing"
DEBUG = False
TESTING = True
SECRET_KEY = os.getenv("SECRET_KEY") or TEST_DEFAULT_SECRET_KEY
ALLOWED_HOSTS = ["testserver", "127.0.0.1", "localhost"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
        "OPTIONS": {
            "timeout": 5,
            "transaction_mode": "IMMEDIATE",
        },
    }
}
