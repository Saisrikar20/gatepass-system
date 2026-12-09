import secrets
from io import BytesIO
from django.conf import settings
from django.core.files.base import ContentFile
from django.core.validators import RegexValidator
from django.db import IntegrityError, models, transaction
from django.db.models import Max
from django.utils import timezone
from PIL import Image
from accounts.models import Department

phone_validator = RegexValidator(r"^\d{10}$", "Phone number must be exactly 10 digits.")


class VisitorCategory(models.Model):
    name = models.CharField(max_length=100, unique=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["name"]
        verbose_name_plural = "Visitor categories"

    def __str__(self):
        return self.name


class Shift(models.Model):
    code = models.CharField(max_length=10, unique=True)
    timing = models.CharField(max_length=50)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["code"]

    def __str__(self):
        return f"Shift {self.code} ({self.timing})"


class SMTPSettings(models.Model):
    is_enabled = models.BooleanField(default=False, verbose_name="Enable SMTP")
    host = models.CharField(max_length=255, blank=True, help_text="e.g. smtp.office365.com or internal mail relay")
    port = models.PositiveIntegerField(default=587)
    use_tls = models.BooleanField(default=True)
    use_ssl = models.BooleanField(default=False)
    username = models.CharField(max_length=255, blank=True)
    password = models.CharField(max_length=255, blank=True)
    from_email = models.EmailField(default="gatepass@mitsubaindia.com")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "SMTP Configuration"
        verbose_name_plural = "SMTP Configuration"

    def __str__(self):
        state = "Enabled" if self.is_enabled else "Disabled"
        return f"SMTP ({state} - {self.host or 'No host'})"


class Gatepass(models.Model):
    class SystemType(models.TextChoices):
        IN_PASS = "IN", "IN Gatepass (Entry)"
        OUT_PASS = "OUT", "OUT Gatepass (Exit)"

    class PassCategory(models.TextChoices):
        VISITOR = "VISITOR", "Visitor Gatepass (Digital Pass)"
        EMPLOYEE_OUT = "EMPLOYEE_OUT", "Employee / Personal Exit (Out Pass)"
        VEHICLE = "VEHICLE", "Vehicle / Fleet Gatepass"

    class ExitType(models.TextChoices):
        OFFICIAL = "OFFICIAL", "Official"
        PERSONAL = "PERSONAL", "Personal"

    class VisitorType(models.TextChoices):
        VISITOR = "VISITOR", "Visitor"
        INTERVIEW = "INTERVIEW", "Interview"
        INTERNSHIP = "INTERNSHIP", "Internship"
        TRAINING = "TRAINING", "Training"

    class ShiftDetail(models.TextChoices):
        TWO_HR = "2HR", "2 Hours Permission"
        ONE_HR = "1HR", "1 Hour Permission"
        HALF_DAY = "HALFDAY", "Half Day"
        LEAVE = "LEAVE", "Leave / Full Day"

    class Status(models.TextChoices):
        PENDING_L1 = "PENDING_L1", "Pending L1 Approval"
        PENDING_L2 = "PENDING_L2", "Pending L2 Approval"
        APPROVED = "APPROVED", "Approved (Ready for Gate)"
        REJECTED = "REJECTED", "Rejected"
        ACTIVE_AT_GATE = "ACTIVE_AT_GATE", "Checked-In / Currently Out"
        COMPLETED = "COMPLETED", "Completed / Closed"
        CANCELLED = "CANCELLED", "Cancelled"

    pass_number = models.PositiveIntegerField(unique=True, editable=False)
    digital_code = models.CharField(max_length=32, unique=True, null=True, blank=True, editable=False)
    system_type = models.CharField(max_length=5, choices=SystemType.choices)
    category = models.CharField(max_length=20, choices=PassCategory.choices)
    exit_type = models.CharField(max_length=15, choices=ExitType.choices, blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING_L1)

    # Mitsuba Out Pass & Common Fields
    date = models.DateField(default=timezone.localdate)
    from_department = models.ForeignKey(
        Department, on_delete=models.PROTECT, related_name="gatepasses"
    )
    to_recipient = models.CharField(max_length=50, default="Security")
    person_name = models.CharField(max_length=150, help_text="Visitor, Employee, or Driver Name")
    visit_destination = models.CharField(max_length=200, blank=True, help_text="Visit / Destination")
    purpose = models.TextField()
    vehicle_no = models.CharField(max_length=50, blank=True, help_text="By Van / Car No.")

    # Visitor-Specific Fields (Digital Pass + Photo ID)
    visitor_category = models.ForeignKey(
        VisitorCategory, on_delete=models.SET_NULL, null=True, blank=True, related_name="gatepasses"
    )
    visitor_type = models.CharField(
        max_length=100, default=VisitorType.VISITOR, blank=True
    )
    visitor_photo = models.ImageField(upload_to="visitor_photos/", blank=True, null=True)
    visitor_phone = models.CharField(max_length=10, blank=True, validators=[phone_validator])
    visitor_email = models.EmailField(blank=True)
    visitor_validity = models.CharField(max_length=100, blank=True, help_text="Pass Validity (e.g. Same Day / 4 hrs)")
    visitor_company = models.CharField(max_length=150, blank=True)
    host_emp_id = models.CharField(max_length=50, blank=True, help_text="Host Employee ID")
    host_employee = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="hosted_visitors",
    )

    # Employee Outpass Shift & ID Fields
    employee_no = models.CharField(max_length=50, blank=True, help_text="Employee No.")
    shift = models.ForeignKey(
        Shift, on_delete=models.SET_NULL, null=True, blank=True, related_name="gatepasses"
    )
    shift_detail = models.CharField(
        max_length=20, choices=ShiftDetail.choices, blank=True, help_text="Shift / Permission Duration"
    )

    # Timing & Odometer
    expected_out_time = models.DateTimeField(null=True, blank=True)
    expected_return_time = models.DateTimeField(null=True, blank=True)
    actual_gate_out_or_in = models.DateTimeField(null=True, blank=True)
    actual_gate_return_or_exit = models.DateTimeField(null=True, blank=True)
    km_out = models.PositiveIntegerField(null=True, blank=True)
    km_in = models.PositiveIntegerField(null=True, blank=True)

    # Approval & Audit
    prepared_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="prepared_passes",
    )
    l1_approver = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="l1_approved_passes",
    )
    l2_approver = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="l2_approved_passes",
    )
    l1_assigned_approver = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_l1_gatepasses",
    )
    l2_assigned_approver = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_l2_gatepasses",
    )
    requires_l2 = models.BooleanField(default=False)
    rejection_reason = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-pass_number"]
        verbose_name_plural = "Gatepasses"

    def save(self, *args, **kwargs):
        if self.category == self.PassCategory.VISITOR:
            self.system_type = self.SystemType.IN_PASS
        elif self.category == self.PassCategory.EMPLOYEE_OUT:
            self.system_type = self.SystemType.OUT_PASS

        if not self.pass_number:
            for _ in range(5):
                try:
                    with transaction.atomic():
                        max_num = Gatepass.objects.aggregate(m=Max("pass_number"))["m"]
                        self.pass_number = (max_num + 1) if max_num else 3100
                        if self.has_digital_pass and not self.digital_code:
                            self.digital_code = f"MIPL-{self.pass_number}-{secrets.token_hex(3).upper()}"
                        self._compress_visitor_photo()
                        return super().save(*args, **kwargs)
                except IntegrityError:
                    self.pass_number = None
                    self.digital_code = None
            raise IntegrityError("Could not allocate a unique pass_number after 5 attempts.")

        if self.has_digital_pass and not self.digital_code:
            self.digital_code = f"MIPL-{self.pass_number}-{secrets.token_hex(3).upper()}"
        self._compress_visitor_photo()
        super().save(*args, **kwargs)

    def _compress_visitor_photo(self):
        if self.visitor_photo and hasattr(self.visitor_photo, "file"):
            try:
                img = Image.open(self.visitor_photo)
                if img.mode in ("RGBA", "P"):
                    img = img.convert("RGB")
                img.thumbnail((600, 600))
                buf = BytesIO()
                img.save(buf, format="JPEG", quality=80)
                name = f"visitor_{self.pass_number}.jpg"
                self.visitor_photo.save(name, ContentFile(buf.getvalue()), save=False)
            except Exception:
                pass

    @property
    def has_digital_pass(self):
        """Visitors get a dedicated Digital Pass; normal employees use standard Out Pass."""
        return self.category == self.PassCategory.VISITOR

    def get_visitor_type_display(self):
        if self.visitor_category:
            return self.visitor_category.name
        mapping = dict(self.VisitorType.choices)
        return mapping.get(self.visitor_type, self.visitor_type or "Visitor")

    @property
    def qr_svg(self):
        """Generate a dynamic inline SVG QR code for Visitor Digital Passes."""
        if not self.has_digital_pass:
            return ""
        import qrcode
        import qrcode.image.svg

        payload = self.digital_code or f"MIPL-{self.pass_number}"
        qr = qrcode.QRCode(box_size=8, border=4, error_correction=qrcode.constants.ERROR_CORRECT_M)
        qr.add_data(payload)
        qr.make(fit=True)
        img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
        buf = BytesIO()
        img.save(buf)
        svg = buf.getvalue().decode("utf-8")
        return svg.replace("<svg ", '<svg style="width:160px;height:160px;background:#ffffff;display:block;" ', 1)

    @property
    def is_overdue(self):
        if self.status == self.Status.ACTIVE_AT_GATE and self.expected_return_time:
            return timezone.now() > self.expected_return_time
        return False

    def __str__(self):
        return f"#{self.pass_number} - {self.get_category_display()} ({self.person_name})"


class GatepassAuditLog(models.Model):
    gatepass = models.ForeignKey(Gatepass, on_delete=models.CASCADE, related_name="audit_logs")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    action = models.CharField(max_length=50)
    remarks = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
