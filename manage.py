#!/usr/bin/env python
"""Django administrative entry point for GatePassPro."""

from __future__ import annotations

import os
import sys

from gatepass_project import resolve_settings_module


def main() -> None:
    """Run administrative tasks."""
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", resolve_settings_module())
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Activate .venv-django and install requirements-django.txt."
        ) from exc
    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
