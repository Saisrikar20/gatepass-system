"""Development Django settings."""

from __future__ import annotations

import os

from .base import *  # noqa: F403
from .base import DEV_DEFAULT_SECRET_KEY

APP_ENV = "development"
DEBUG = True
SECRET_KEY = os.getenv("SECRET_KEY") or DEV_DEFAULT_SECRET_KEY
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
