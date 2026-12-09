"""Append-only AuditLog model for GatePassPro."""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.db.models import Q


class AuditLog(models.Model):
    """Append-only security, lifecycle, and failed-scan audit record."""

    class EntityType(models.TextChoices):
        USER = "user", "User"
        VISITOR = "visitor", "Visitor"
        GATE_PASS = "gate_pass", "Gate Pass"
        SYSTEM = "system", "System"

    actor_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_logs",
    )
    gate_pass = models.ForeignKey(
        "passes.GatePass",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_logs",
    )
    action = models.CharField(max_length=64)
    entity_type = models.CharField(max_length=20, choices=EntityType.choices)
    entity_id = models.BigIntegerField(null=True, blank=True)
    details = models.TextField(blank=True, default="")
    ip_address = models.CharField(max_length=64, null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "audit_logs"
        ordering = ["-id"]
        indexes = [
            models.Index(fields=["gate_pass", "created_at"], name="idx_audit_logs_pass_id"),
            models.Index(fields=["actor_user", "created_at"], name="idx_audit_logs_actor_id"),
            models.Index(fields=["action", "created_at"], name="idx_audit_logs_action"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(entity_type__in=["user", "visitor", "gate_pass", "system"]),
                name="audit_logs_valid_entity_type",
            ),
        ]

    def save(self, *args, **kwargs) -> None:
        if not self._state.adding or self.pk is not None:
            raise PermissionError("audit_logs is append-only: UPDATE is forbidden.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionError("audit_logs is append-only: DELETE is forbidden.")

    def __str__(self) -> str:
        return f"[{self.created_at}] {self.action} ({self.entity_type})"
