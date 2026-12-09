from django import forms
from django.contrib import admin, messages
from django.core.mail import get_connection, send_mail
from .models import Gatepass, GatepassAuditLog, SMTPSettings, Shift, VisitorCategory


@admin.register(Shift)
class ShiftAdmin(admin.ModelAdmin):
    list_display = ("code", "timing", "is_active")
    list_filter = ("is_active",)
    search_fields = ("code", "timing")


class SMTPSettingsForm(forms.ModelForm):
    password = forms.CharField(
        required=False,
        widget=forms.PasswordInput(render_value=True),
        help_text="SMTP password or app password.",
    )

    class Meta:
        model = SMTPSettings
        fields = "__all__"


@admin.action(description="Send test email to my admin email")
def send_test_smtp_email(modeladmin, request, queryset):
    cfg = queryset.first()
    if not cfg or not cfg.is_enabled or not cfg.host:
        modeladmin.message_user(request, "Enable SMTP and enter an SMTP host first.", level=messages.ERROR)
        return
    if not request.user.email:
        modeladmin.message_user(request, "Your admin account has no email address configured.", level=messages.ERROR)
        return
    try:
        conn = get_connection(
            backend="django.core.mail.backends.smtp.EmailBackend",
            host=cfg.host,
            port=cfg.port,
            username=cfg.username,
            password=cfg.password,
            use_tls=cfg.use_tls,
            use_ssl=cfg.use_ssl,
        )
        send_mail(
            "Mitsuba Gatepass SMTP Test",
            "SMTP configuration is working properly.",
            cfg.from_email,
            [request.user.email],
            connection=conn,
        )
        modeladmin.message_user(request, f"Test email sent to {request.user.email}.", level=messages.SUCCESS)
    except Exception as exc:
        modeladmin.message_user(request, f"SMTP test failed: {exc}", level=messages.ERROR)


@admin.register(SMTPSettings)
class SMTPSettingsAdmin(admin.ModelAdmin):
    form = SMTPSettingsForm
    list_display = ("is_enabled", "host", "port", "use_tls", "use_ssl", "username", "from_email", "updated_at")
    actions = [send_test_smtp_email]

    def has_module_permission(self, request):
        return request.user.is_superuser

    def has_view_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_add_permission(self, request):
        return request.user.is_superuser and not SMTPSettings.objects.exists()

    def has_change_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser


@admin.register(VisitorCategory)
class VisitorCategoryAdmin(admin.ModelAdmin):
    list_display = ("name", "is_active")
    list_filter = ("is_active",)
    search_fields = ("name",)


@admin.register(Gatepass)
class GatepassAdmin(admin.ModelAdmin):
    list_display = ("pass_number", "system_type", "category", "person_name", "from_department", "shift", "status", "l1_assigned_approver", "l2_assigned_approver", "date")
    list_filter = ("system_type", "category", "status", "from_department", "shift")
    search_fields = ("pass_number", "person_name", "vehicle_no")


@admin.register(GatepassAuditLog)
class GatepassAuditLogAdmin(admin.ModelAdmin):
    list_display = ("gatepass", "actor", "action", "timestamp")
    readonly_fields = ("gatepass", "actor", "action", "remarks", "ip_address", "timestamp")
