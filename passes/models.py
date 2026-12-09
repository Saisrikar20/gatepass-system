"""Visitor and GatePass models with identity minimization and status transitions."""

from __future__ import annotations

import re

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models
from django.db.models import F, Q

_ID_LAST4_PATTERN = re.compile(r"^[A-Za-z0-9]{1,4}$")


class InvalidStatusTransitionError(ValidationError):
    """Raised when an operation violates the GatePass status state machine."""


def sanitize_id_last4(raw_value: str | None) -> str | None:
    """Enforce minimized visitor identity storage (at most 4 alphanumeric chars)."""
    if raw_value is None:
        return None
    cleaned = raw_value.strip()
    if not cleaned:
        return None
    if not _ID_LAST4_PATTERN.match(cleaned):
        raise ValidationError(
            "Only the last 1 to 4 alphanumeric characters of an ID document may be stored."
        )
    return cleaned.upper()


class Visitor(models.Model):
    """Visitor identity and screening profile (registered accounts and walk-ins)."""

    class IDType(models.TextChoices):
        NATIONAL_ID = "NATIONAL_ID", "National ID"
        PASSPORT = "PASSPORT", "Passport"
        DRIVERS_LICENSE = "DRIVERS_LICENSE", "Driver's License"
        COMPANY_ID = "COMPANY_ID", "Company ID"
        OTHER = "OTHER", "Other"

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="visitor_profile",
    )
    full_name = models.CharField(max_length=120)
    email = models.EmailField(max_length=254, null=True, blank=True, db_collation="NOCASE")
    phone = models.CharField(max_length=30)
    company = models.CharField(max_length=120, blank=True, default="")
    id_type = models.CharField(
        max_length=24,
        choices=IDType.choices,
        null=True,
        blank=True,
    )
    id_last4 = models.CharField(
        max_length=4,
        null=True,
        blank=True,
        validators=[
            RegexValidator(
                regex=r"^[A-Za-z0-9]{1,4}$",
                message="Only the last 1 to 4 alphanumeric characters of an ID document may be stored.",
            )
        ],
    )
    vehicle_number = models.CharField(max_length=24, blank=True, default="")
    is_blacklisted = models.BooleanField(default=False)
    notes = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "visitors"
        indexes = [
            models.Index(fields=["phone"], name="idx_visitors_phone"),
            models.Index(fields=["email"], name="idx_visitors_email"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(id_type__isnull=True)
                | Q(
                    id_type__in=[
                        "NATIONAL_ID",
                        "PASSPORT",
                        "DRIVERS_LICENSE",
                        "COMPANY_ID",
                        "OTHER",
                    ]
                ),
                name="visitors_valid_id_type",
            ),
        ]

    def clean(self) -> None:
        super().clean()
        self.id_last4 = sanitize_id_last4(self.id_last4)
        if self.id_type is not None and not self.id_type.strip():
            self.id_type = None
        if self.email is not None:
            cleaned_email = self.email.strip().lower()
            self.email = cleaned_email or None

    def __str__(self) -> str:
        return f"{self.full_name} ({self.phone})"


class GatePass(models.Model):
    """Digital visitor gate pass with lifecycle constraints and QR nonce."""

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        APPROVED = "APPROVED", "Approved"
        REJECTED = "REJECTED", "Rejected"
        CHECKED_IN = "CHECKED_IN", "Checked In"
        CHECKED_OUT = "CHECKED_OUT", "Checked Out"
        CANCELLED = "CANCELLED", "Cancelled"
        EXPIRED = "EXPIRED", "Expired"

    ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
        Status.PENDING: frozenset(
            {Status.APPROVED, Status.REJECTED, Status.CANCELLED, Status.EXPIRED}
        ),
        Status.APPROVED: frozenset(
            {Status.CHECKED_IN, Status.CANCELLED, Status.EXPIRED}
        ),
        Status.CHECKED_IN: frozenset({Status.CHECKED_OUT}),
        Status.REJECTED: frozenset(),
        Status.CHECKED_OUT: frozenset(),
        Status.CANCELLED: frozenset(),
        Status.EXPIRED: frozenset(),
    }

    pass_code = models.CharField(max_length=32, unique=True)
    visitor = models.ForeignKey(
        Visitor,
        on_delete=models.PROTECT,
        related_name="gate_passes",
    )
    requested_by_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="requested_passes",
    )
    approved_by_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="approved_passes",
    )
    checked_in_by_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="checked_in_passes",
    )
    checked_out_by_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="checked_out_passes",
    )
    host_name = models.CharField(max_length=120)
    host_department = models.CharField(max_length=100)
    purpose = models.CharField(max_length=250)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING,
    )
    valid_from = models.DateTimeField()
    valid_until = models.DateTimeField()
    qr_nonce = models.CharField(max_length=64, unique=True)
    decision_reason = models.CharField(max_length=250, blank=True, default="")
    decided_at = models.DateTimeField(null=True, blank=True)
    checked_in_at = models.DateTimeField(null=True, blank=True)
    checked_out_at = models.DateTimeField(null=True, blank=True)
    cancelled_at = models.DateTimeField(null=True, blank=True)
    scan_version = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "gate_passes"
        indexes = [
            models.Index(fields=["visitor", "id"], name="idx_gate_passes_visitor_id"),
            models.Index(fields=["status", "valid_until"], name="idx_gate_passes_status"),
            models.Index(fields=["valid_from", "valid_until"], name="idx_gate_passes_valid_win"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(
                    status__in=[
                        "PENDING",
                        "APPROVED",
                        "REJECTED",
                        "CHECKED_IN",
                        "CHECKED_OUT",
                        "CANCELLED",
                        "EXPIRED",
                    ]
                ),
                name="gate_passes_valid_status",
            ),
            models.CheckConstraint(
                condition=Q(valid_until__gt=F("valid_from")),
                name="gate_passes_valid_window",
            ),
            models.CheckConstraint(
                condition=Q(checked_out_at__isnull=True) | Q(checked_in_at__isnull=False),
                name="gate_passes_checkout_requires_checkin",
            ),
            models.CheckConstraint(
                condition=Q(checked_out_at__isnull=True)
                | Q(checked_out_at__gte=F("checked_in_at")),
                name="gate_passes_checkout_after_checkin",
            ),
            models.CheckConstraint(
                condition=Q(scan_version__gte=0),
                name="gate_passes_nonneg_scan_version",
            ),
        ]

    @classmethod
    def validate_status_transition(cls, current_status: str, target_status: str) -> None:
        """Enforce legal gate pass status transitions."""
        if current_status not in cls.Status.values or target_status not in cls.Status.values:
            raise InvalidStatusTransitionError(
                f"Unknown status transition: {current_status} -> {target_status}."
            )
        if target_status not in cls.ALLOWED_TRANSITIONS[current_status]:
            raise InvalidStatusTransitionError(
                f"Cannot transition gate pass from {current_status} to {target_status}."
            )

    def clean(self) -> None:
        super().clean()
        if self.valid_from and self.valid_until and self.valid_until <= self.valid_from:
            raise ValidationError("valid_until must be strictly later than valid_from.")
        if self.checked_out_at and not self.checked_in_at:
            raise ValidationError("checked_out_at requires checked_in_at.")
        if self.checked_out_at and self.checked_in_at and self.checked_out_at < self.checked_in_at:
            raise ValidationError("checked_out_at cannot be earlier than checked_in_at.")

    def __str__(self) -> str:
        return f"{self.pass_code} [{self.status}]"
