from django.contrib import admin
from .models import Gatepass, GatepassAuditLog


@admin.register(Gatepass)
class GatepassAdmin(admin.ModelAdmin):
    list_display = ("pass_number", "system_type", "category", "person_name", "from_department", "status", "l1_assigned_approver", "l2_assigned_approver", "date")
    list_filter = ("system_type", "category", "status", "from_department")
    search_fields = ("pass_number", "person_name", "vehicle_no")


@admin.register(GatepassAuditLog)
class GatepassAuditLogAdmin(admin.ModelAdmin):
    list_display = ("gatepass", "actor", "action", "timestamp")
    readonly_fields = ("gatepass", "actor", "action", "remarks", "ip_address", "timestamp")
