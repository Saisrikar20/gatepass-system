"""Custom User model and manager for GatePassPro."""

from __future__ import annotations

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.contrib.auth.models import PermissionsMixin
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import models
from django.db.models import Q


class UserManager(BaseUserManager):
    """Manager for email-authenticated GatePassPro accounts."""

    def _create_user(
        self,
        *,
        email: str,
        full_name: str,
        password: str | None,
        role: str,
        **extra_fields,
    ) -> "User":
        clean_name = (full_name or "").strip()
        if not clean_name:
            raise ValueError("Full name is required.")

        clean_email = self.normalize_email(email or "").strip().lower()
        if not clean_email:
            raise ValueError("Email address is required.")
        try:
            validate_email(clean_email)
        except ValidationError as exc:
            raise ValueError("Please enter a valid email address.") from exc

        clean_role = (role or "").strip().lower()
        if clean_role not in User.Role.values:
            raise ValueError(f"Invalid role '{role}'.")

        if not password or password.strip() != password:
            raise ValueError("A non-empty password without leading/trailing whitespace is required.")

        user = self.model(
            email=clean_email,
            full_name=clean_name,
            role=clean_role,
            **extra_fields,
        )
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_user(
        self,
        email: str,
        full_name: str,
        password: str | None = None,
        role: str = "visitor",
        **extra_fields,
    ) -> "User":
        """Create a regular Visitor, Security, or Admin user."""
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        return self._create_user(
            email=email,
            full_name=full_name,
            password=password,
            role=role,
            **extra_fields,
        )

    def create_superuser(
        self,
        email: str,
        full_name: str,
        password: str | None = None,
        **extra_fields,
    ) -> "User":
        """Create an active Admin superuser."""
        extra_fields["role"] = User.Role.ADMIN
        extra_fields["is_staff"] = True
        extra_fields["is_superuser"] = True
        extra_fields["is_active"] = True
        return self._create_user(
            email=email,
            full_name=full_name,
            password=password,
            **extra_fields,
        )


class User(AbstractBaseUser, PermissionsMixin):
    """Custom authentication user supporting Admin, Security, and Visitor roles."""

    class Role(models.TextChoices):
        ADMIN = "admin", "Admin"
        SECURITY = "security", "Security"
        VISITOR = "visitor", "Visitor"

    full_name = models.CharField(max_length=120)
    email = models.EmailField(max_length=254, unique=True, db_collation="NOCASE")
    phone = models.CharField(max_length=30, blank=True, default="")
    role = models.CharField(max_length=20, choices=Role.choices, default=Role.VISITOR)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    failed_login_attempts = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["full_name"]

    class Meta:
        db_table = "users"
        constraints = [
            models.CheckConstraint(
                condition=Q(role__in=["admin", "security", "visitor"]),
                name="users_valid_role",
            ),
            models.CheckConstraint(
                condition=Q(failed_login_attempts__gte=0),
                name="users_nonneg_failed_attempts",
            ),
        ]

    @property
    def is_admin_role(self) -> bool:
        return self.role == self.Role.ADMIN

    @property
    def is_security_role(self) -> bool:
        return self.role == self.Role.SECURITY

    @property
    def is_visitor_role(self) -> bool:
        return self.role == self.Role.VISITOR

    def __str__(self) -> str:
        return f"{self.full_name} <{self.email}> ({self.role})"
