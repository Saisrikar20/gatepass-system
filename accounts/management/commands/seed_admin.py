"""Management command to create only the initial Admin account."""

from __future__ import annotations

import getpass
import json
import os

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from audit.models import AuditLog


class Command(BaseCommand):
    """Seed the initial active Admin account (no Security accounts seeded)."""

    help = "Create the initial GatePassPro Admin account only."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--name", default=None, help="Full name for the Admin user.")
        parser.add_argument("--email", default=None, help="Email address for the Admin user.")
        parser.add_argument("--password", default=None, help="Password for the Admin user.")

    def _prompt_password(self) -> str:
        password = getpass.getpass("Admin password: ")
        confirm = getpass.getpass("Confirm admin password: ")
        if password != confirm:
            raise CommandError("Passwords do not match.")
        return password

    def handle(self, *args, **options) -> None:
        User = get_user_model()

        existing_admin = User.objects.filter(role=User.Role.ADMIN).first()
        if existing_admin is not None:
            raise CommandError(
                f"An Admin account already exists ({existing_admin.email}). Aborting without changes."
            )

        admin_name = (options["name"] or os.getenv("ADMIN_NAME") or "").strip()
        if not admin_name:
            admin_name = input("Admin full name [System Administrator]: ").strip() or "System Administrator"

        admin_email = (options["email"] or os.getenv("ADMIN_EMAIL") or "").strip().lower()
        if not admin_email:
            admin_email = input("Admin email: ").strip().lower()

        admin_password = options["password"]
        if admin_password is None:
            admin_password = self._prompt_password()

        if not admin_password or admin_password.strip() != admin_password:
            raise CommandError("Password must not be empty or have leading/trailing whitespace.")

        candidate_user = User(email=admin_email, full_name=admin_name, role=User.Role.ADMIN)
        try:
            validate_password(admin_password, user=candidate_user)
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages)) from exc

        with transaction.atomic():
            try:
                admin_user = User.objects.create_superuser(
                    email=admin_email,
                    full_name=admin_name,
                    password=admin_password,
                )
            except ValueError as exc:
                raise CommandError(str(exc)) from exc

            AuditLog.objects.create(
                actor_user=admin_user,
                action="USER_ADMIN_SEEDED",
                entity_type=AuditLog.EntityType.USER,
                entity_id=admin_user.id,
                details=json.dumps(
                    {"email": admin_user.email, "role": admin_user.role},
                    separators=(",", ":"),
                    sort_keys=True,
                ),
            )

        self.stdout.write(
            self.style.SUCCESS(
                f"Created initial Admin account: {admin_user.email} (id={admin_user.id})."
            )
        )
