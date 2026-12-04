from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from .forms import EmployeeOutPassForm, VehiclePassForm, VisitorPassForm
from .models import Gatepass, GatepassAuditLog


def _log_audit(gatepass, user, action, remarks="", request=None):
    ip = request.META.get("REMOTE_ADDR") if request else None
    actor = user if (user and user.is_authenticated) else None
    GatepassAuditLog.objects.create(
        gatepass=gatepass, actor=actor, action=action, remarks=remarks, ip_address=ip
    )


def home(request):
    if request.user.is_authenticated:
        return redirect("gatepass:dashboard")
    return render(request, "gatepass/home.html")


@login_required
def dashboard(request):
    user = request.user
    if user.role == user.Role.ADMIN or user.is_staff:
        my_passes = Gatepass.objects.all()[:15]
    else:
        my_passes = Gatepass.objects.filter(
            Q(prepared_by=user) | Q(l1_approver=user) | Q(l2_approver=user)
        ).distinct()[:15]
    pending_approvals = Gatepass.objects.none()

    if user.is_approver:
        if user.role == user.Role.HOD:
            pending_approvals = Gatepass.objects.filter(
                status=Gatepass.Status.PENDING_L1, from_department=user.department
            )
        elif user.role == user.Role.HR:
            pending_approvals = Gatepass.objects.filter(status=Gatepass.Status.PENDING_L2)
        else:
            pending_approvals = Gatepass.objects.filter(
                status__in=[Gatepass.Status.PENDING_L1, Gatepass.Status.PENDING_L2]
            )

    context = {
        "my_passes": my_passes,
        "pending_approvals": pending_approvals,
        "ready_count": Gatepass.objects.filter(status=Gatepass.Status.APPROVED).count(),
        "active_count": Gatepass.objects.filter(status=Gatepass.Status.ACTIVE_AT_GATE).count(),
    }
    return render(request, "gatepass/dashboard.html", context)


def _handle_create(request, form_class, template_name, title):
    form_kwargs = {}
    if form_class is EmployeeOutPassForm:
        form_kwargs["user"] = request.user

    if request.method == "POST":
        form = form_class(request.POST, request.FILES, **form_kwargs)
        if form.is_valid():
            gp = form.save(commit=False)
            gp.prepared_by = request.user if request.user.is_authenticated else None
            if (
                form_class is EmployeeOutPassForm
                and request.user.role == request.user.Role.HR
            ):
                gp.status = Gatepass.Status.PENDING_L2
            gp.save()
            _log_audit(gp, request.user, "CREATED", f"{gp.get_category_display()} submitted", request)
            messages.success(request, f"Gatepass #{gp.pass_number} created successfully.")
            if gp.has_digital_pass:
                if not request.user.is_authenticated:
                    request.session["my_visitor_pass"] = gp.pass_number
                return redirect("gatepass:visitor_digital_pass", pass_number=gp.pass_number)
            return redirect("gatepass:pass_detail", pass_number=gp.pass_number)
    else:
        initial = {"from_department": request.user.department} if request.user.is_authenticated else {}
        if form_class is EmployeeOutPassForm and request.user.is_authenticated:
            initial["person_name"] = request.user.get_full_name() or request.user.username
        form = form_class(initial=initial, **form_kwargs)
    return render(request, template_name, {"form": form, "title": title})


def visitor_portal(request):
    if request.user.is_authenticated:
        visitor_passes = Gatepass.objects.filter(category=Gatepass.PassCategory.VISITOR)[:20]
    else:
        my_pass_no = request.session.get("my_visitor_pass")
        visitor_passes = (
            Gatepass.objects.filter(pass_number=my_pass_no, category=Gatepass.PassCategory.VISITOR)
            if my_pass_no
            else Gatepass.objects.none()
        )
    return render(request, "gatepass/visitor_portal.html", {"visitor_passes": visitor_passes})


@login_required
def employee_portal(request):
    employee_passes = Gatepass.objects.filter(
        category__in=[Gatepass.PassCategory.EMPLOYEE_OUT, Gatepass.PassCategory.VEHICLE]
    )[:20]
    return render(request, "gatepass/employee_portal.html", {"employee_passes": employee_passes})


def create_visitor_pass(request):
    if request.user.is_authenticated and request.user.role in {
        request.user.Role.REQUESTER,
        request.user.Role.HOD,
        request.user.Role.HR,
    }:
        messages.error(request, "Visitor gatepass registration is not available for your role.")
        return redirect("gatepass:dashboard")
    return _handle_create(request, VisitorPassForm, "gatepass/visitor_form.html", "New Visitor Gatepass (IN)")


@login_required
def create_employee_out_pass(request):
    return _handle_create(request, EmployeeOutPassForm, "gatepass/pass_form.html", "New Employee Out Pass (OUT)")


@login_required
def create_vehicle_pass(request):
    return _handle_create(request, VehiclePassForm, "gatepass/pass_form.html", "New Vehicle / Fleet Gatepass")


@login_required
def pass_detail(request, pass_number):
    gp = get_object_or_404(Gatepass, pass_number=pass_number)
    return render(request, "gatepass/pass_detail.html", {"gp": gp})


def visitor_digital_pass(request, pass_number):
    gp = get_object_or_404(Gatepass, pass_number=pass_number)
    if not request.user.is_authenticated and request.session.get("my_visitor_pass") != gp.pass_number:
        messages.error(request, "Access denied: you can only view your own visitor pass on this device.")
        return redirect("gatepass:visitor_portal")
    if not gp.has_digital_pass:
        messages.info(request, "Digital Pass is generated for Visitors only. Showing standard Out Pass.")
        return redirect("gatepass:pass_detail", pass_number=gp.pass_number)
    return render(request, "gatepass/visitor_digital_pass.html", {"gp": gp})


@login_required
def approve_or_reject_pass(request, pass_number):
    if not request.user.is_approver:
        raise PermissionDenied("Only Approvers can perform this action.")
    gp = get_object_or_404(Gatepass, pass_number=pass_number)
    if request.method == "POST":
        decision = request.POST.get("decision")
        remarks = request.POST.get("remarks", "").strip()
        if decision == "APPROVE":
            if gp.status == Gatepass.Status.PENDING_L1:
                if request.user.role not in {request.user.Role.HOD, request.user.Role.LOGISTICS, request.user.Role.ADMIN}:
                    raise PermissionDenied("Only HOD/Logistics/Admin can perform L1 approval.")
                gp.l1_approver = request.user
                l1_approver_submitted_pass = gp.prepared_by_id == request.user.id
                gp.status = (
                    Gatepass.Status.PENDING_L2
                    if gp.requires_l2 or l1_approver_submitted_pass
                    else Gatepass.Status.APPROVED
                )
                _log_audit(gp, request.user, "L1_APPROVED", remarks, request)
            elif gp.status == Gatepass.Status.PENDING_L2:
                if request.user.role not in {request.user.Role.HR, request.user.Role.ADMIN}:
                    raise PermissionDenied("Only HR/Admin can perform L2 approval.")
                gp.l2_approver = request.user
                gp.status = Gatepass.Status.APPROVED
                _log_audit(gp, request.user, "L2_APPROVED", remarks, request)
            gp.save()
            messages.success(request, f"Pass #{gp.pass_number} approved.")
        elif decision == "REJECT":
            if gp.status == Gatepass.Status.PENDING_L1 and request.user.role not in {request.user.Role.HOD, request.user.Role.LOGISTICS, request.user.Role.ADMIN}:
                raise PermissionDenied("Only HOD/Logistics/Admin can reject at L1.")
            if gp.status == Gatepass.Status.PENDING_L2 and request.user.role not in {request.user.Role.HR, request.user.Role.ADMIN}:
                raise PermissionDenied("Only HR/Admin can reject at L2.")
            if not remarks:
                messages.error(request, "Rejection reason is mandatory.")
                return redirect(request.META.get("HTTP_REFERER") or "gatepass:dashboard")
            gp.status = Gatepass.Status.REJECTED
            gp.rejection_reason = remarks
            gp.save()
            _log_audit(gp, request.user, "REJECTED", remarks, request)
            messages.warning(request, f"Pass #{gp.pass_number} rejected.")
    return redirect("gatepass:dashboard")


@login_required
def security_console(request):
    if not request.user.is_security:
        raise PermissionDenied("Security Gate Officer access required.")
    q = request.GET.get("q", "").strip()
    base_qs = Gatepass.objects.all()
    if q:
        base_qs = base_qs.filter(
            Q(pass_number__icontains=q) | Q(person_name__icontains=q) | Q(vehicle_no__icontains=q)
        )
    context = {
        "q": q,
        "ready_passes": base_qs.filter(status=Gatepass.Status.APPROVED),
        "active_passes": base_qs.filter(status=Gatepass.Status.ACTIVE_AT_GATE),
    }
    return render(request, "gatepass/security_console.html", context)


@login_required
def security_gate_action(request, pass_number):
    if not request.user.is_security:
        raise PermissionDenied("Security Gate Officer access required.")
    gp = get_object_or_404(Gatepass, pass_number=pass_number)
    if request.method == "POST":
        action = request.POST.get("gate_action")
        if action == "CHECK_IN_OR_OUT" and gp.status == Gatepass.Status.APPROVED:
            km_out = request.POST.get("km_out")
            if km_out:
                gp.km_out = int(km_out)
            gp.actual_gate_out_or_in = timezone.now()
            gp.status = Gatepass.Status.ACTIVE_AT_GATE
            gp.save()
            _log_audit(gp, request.user, "GATE_CHECK_IN_OR_OUT", f"Km Out: {gp.km_out or 'N/A'}", request)
            messages.success(request, f"Pass #{gp.pass_number} logged at gate.")
        elif action == "CLOSE" and gp.status == Gatepass.Status.ACTIVE_AT_GATE:
            km_in = request.POST.get("km_in")
            if km_in:
                km_in_val = int(km_in)
                if gp.km_out is not None and km_in_val < gp.km_out:
                    messages.error(request, "Km In cannot be less than Km Out.")
                    return redirect("gatepass:security_console")
                gp.km_in = km_in_val
            gp.actual_gate_return_or_exit = timezone.now()
            gp.status = Gatepass.Status.COMPLETED
            gp.save()
            _log_audit(gp, request.user, "GATE_CLOSED", f"Km In: {gp.km_in or 'N/A'}", request)
            messages.success(request, f"Pass #{gp.pass_number} closed.")
    return redirect("gatepass:security_console")
