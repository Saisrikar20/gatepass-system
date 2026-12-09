from django.contrib.auth.models import AbstractUser
from django.core.validators import RegexValidator
from django.db import models

phone_validator = RegexValidator(r"^\d{10}$", "Phone number must be exactly 10 digits.")


class Department(models.Model):
    name = models.CharField(max_length=100, unique=True)
    code = models.CharField(max_length=20, unique=True)

    def __str__(self):
        return f"{self.name} ({self.code})"


class User(AbstractUser):
    class Role(models.TextChoices):
        REQUESTER = "REQUESTER", "Requester (Employee / Host)"
        HOD = "HOD", "Approver (Department HOD)"
        HR = "HR", "Approver (HR Manager)"
        LOGISTICS = "LOGISTICS", "Approver (Logistics / Admin)"
        SECURITY = "SECURITY", "Security Gate Officer"
        ADMIN = "ADMIN", "System Administrator"

    role = models.CharField(max_length=20, choices=Role.choices, default=Role.REQUESTER)
    department = models.ForeignKey(
        Department, on_delete=models.SET_NULL, null=True, blank=True, related_name="members"
    )
    employee_id = models.CharField(max_length=30, blank=True)
    phone = models.CharField(max_length=10, blank=True, validators=[phone_validator])

    @property
    def is_approver(self):
        return self.role in {self.Role.HOD, self.Role.HR, self.Role.LOGISTICS, self.Role.ADMIN}

    @property
    def is_security(self):
        return self.role in {self.Role.SECURITY, self.Role.ADMIN}
