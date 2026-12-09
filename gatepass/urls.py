from django.urls import path
from . import views

app_name = "gatepass"

urlpatterns = [
    path("", views.home, name="home"),
    path("gate-scan/", views.gate_time_scan, name="gate_time_scan"),
    path("health/", views.health_check, name="health_check"),
    path("mustering/", views.mustering_report, name="mustering_report"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("export/", views.export_excel_csv, name="export_excel_csv"),
    path("visitor/", views.visitor_portal, name="visitor_portal"),
    path("employee/", views.employee_portal, name="employee_portal"),
    path("visitor/new/", views.create_visitor_pass, name="create_visitor"),
    path("outpass/new/", views.create_employee_out_pass, name="create_outpass"),
    path("vehicle/new/", views.create_vehicle_pass, name="create_vehicle"),
    path("pass/<int:pass_number>/", views.pass_detail, name="pass_detail"),
    path("outpass/<int:pass_number>/edit/", views.edit_employee_out_pass, name="edit_outpass"),
    path("outpass/<int:pass_number>/delete/", views.delete_employee_out_pass, name="delete_outpass"),
    path("pass/<int:pass_number>/digital/", views.visitor_digital_pass, name="visitor_digital_pass"),
    path("pass/<int:pass_number>/action/", views.approve_or_reject_pass, name="approve_reject"),
    path("pass/<int:pass_number>/escalate/", views.escalate_unseen_pass, name="escalate_unseen"),
    path("security/", views.security_console, name="security_console"),
    path("security/<int:pass_number>/gate/", views.security_gate_action, name="security_gate_action"),
]
