from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST
from django.utils import timezone
from accounts.models import User
from .forms import EmployeeOutPassEditForm, EmployeeOutPassForm, VehiclePassForm, VisitorPassForm
from .models import Gatepass, GatepassAuditLog


def _log_audit(gatepass, user, action, remarks="", request=None):
    ip = request.META.get("REMOTE_ADDR") if request else None
    actor = user if (user and user.is_authenticated) else None
    GatepassAuditLog.objects.create(
        gatepass=gatepass, actor=actor, action=action, remarks=remarks, ip_address=ip
    )


def _send_visitor_pass_email(gp, request=None):
    """Send Digital Visitor Pass details to gp.visitor_email if provided."""
    if not gp.has_digital_pass or not gp.visitor_email:
        return
    from django.conf import settings
    from django.core.mail import EmailMultiAlternatives, get_connection
    from .models import SMTPSettings

    pass_url = request.build_absolute_uri(f"/pass/{gp.pass_number}/digital/") if request else f"/pass/{gp.pass_number}/digital/"
    subject = f"Mitsuba Digital Visitor Pass #{gp.pass_number} ({gp.get_status_display()})"
    text_body = (
        f"MITSUBA INDIA PRIVATE LIMITED - Digital Visitor Pass\n"
        f"Pass No.: #{gp.pass_number}\n"
        f"Category: {gp.get_visitor_type_display()}\n"
        f"Name: {gp.person_name}\n"
        f"Department: {gp.from_department.code if gp.from_department else '-'}\n"
        f"Host Emp ID: {gp.host_emp_id or '-'}\n"
        f"Validity: {gp.visitor_validity or '-'}\n"
        f"Purpose: {gp.purpose}\n"
        f"Status: {gp.get_status_display()}\n"
        f"View Pass: {pass_url}\n"
    )
    html_body = (
        f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:480px;border:1px solid #dbe2ea;padding:20px;'>"
        f"<h2 style='color:#001242;margin-top:0;'>MITSUBA INDIA PRIVATE LIMITED</h2>"
        f"<p><strong>Digital Visitor Pass #{gp.pass_number}</strong> — {gp.get_status_display()}</p>"
        f"<p><strong>Name:</strong> {gp.person_name}<br>"
        f"<strong>Category:</strong> {gp.get_visitor_type_display()}<br>"
        f"<strong>Department:</strong> {gp.from_department.code if gp.from_department else '-'}<br>"
        f"<strong>Host Emp ID:</strong> {gp.host_emp_id or '-'}<br>"
        f"<strong>Validity:</strong> {gp.visitor_validity or '-'}<br>"
        f"<strong>Purpose:</strong> {gp.purpose}</p>"
        f"<div style='margin:16px 0;'>{gp.qr_svg}</div>"
        f"<p><a href='{pass_url}'>Open Digital Visitor Pass</a></p>"
        f"</div>"
    )
    try:
        smtp_cfg = SMTPSettings.objects.filter(is_enabled=True).first()
        if smtp_cfg and smtp_cfg.host:
            conn = get_connection(
                backend="django.core.mail.backends.smtp.EmailBackend",
                host=smtp_cfg.host,
                port=smtp_cfg.port,
                username=smtp_cfg.username,
                password=smtp_cfg.password,
                use_tls=smtp_cfg.use_tls,
                use_ssl=smtp_cfg.use_ssl,
            )
            from_email = smtp_cfg.from_email
        else:
            conn = None
            from_email = settings.DEFAULT_FROM_EMAIL
        msg = EmailMultiAlternatives(subject, text_body, from_email, [gp.visitor_email], connection=conn)
        msg.attach_alternative(html_body, "text/html")
        msg.send(fail_silently=False)
        _log_audit(gp, request.user if request else None, "EMAIL_SENT", f"Sent to {gp.visitor_email}", request)
    except Exception:
        pass


def _can_manage_pending_outpass(user, gatepass):
    if (
        gatepass.category != Gatepass.PassCategory.EMPLOYEE_OUT
        or gatepass.status not in {Gatepass.Status.PENDING_L1, Gatepass.Status.PENDING_L2}
    ):
        return False

    if gatepass.prepared_by_id == user.id:
        return True

    if gatepass.status == Gatepass.Status.PENDING_L1:
        return gatepass.l1_assigned_approver_id == user.id

    if gatepass.l2_assigned_approver_id:
        return (
            gatepass.l2_assigned_approver_id == user.id
            and user.role in {user.Role.HR, user.Role.ADMIN}
        )
    return user.role in {user.Role.HR, user.Role.ADMIN}


def _can_view_pass(user, gatepass):
    if gatepass.category != Gatepass.PassCategory.EMPLOYEE_OUT:
        return True
    if gatepass.status == Gatepass.Status.PENDING_L1:
        return gatepass.prepared_by_id == user.id or gatepass.l1_assigned_approver_id == user.id
    if gatepass.status == Gatepass.Status.PENDING_L2 and gatepass.l2_assigned_approver_id:
        return gatepass.prepared_by_id == user.id or gatepass.l2_assigned_approver_id == user.id
    return True


def home(request):
    if request.user.is_authenticated:
        return redirect("gatepass:dashboard")
    return render(request, "gatepass/home.html")


@login_required
def dashboard(request):
    user = request.user
    if user.role in {user.Role.ADMIN, user.Role.HR} or user.is_staff:
        my_passes = Gatepass.objects.all()
    else:
        my_passes = Gatepass.objects.filter(
            Q(prepared_by=user)
            | Q(l1_approver=user)
            | Q(l2_approver=user)
            | Q(l1_assigned_approver=user)
            | Q(l2_assigned_approver=user)
        ).distinct()
    my_passes = my_passes.filter(
        ~Q(category=Gatepass.PassCategory.EMPLOYEE_OUT, status=Gatepass.Status.PENDING_L1)
        | Q(prepared_by=user)
        | Q(l1_assigned_approver=user)
    ).filter(
        ~Q(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            l2_assigned_approver__isnull=False,
        )
        | Q(prepared_by=user)
        | Q(l2_assigned_approver=user)
    )
    pending_approvals = Gatepass.objects.none()

    if user.is_approver:
        if user.role == user.Role.HOD:
            pending_approvals = Gatepass.objects.filter(
                status=Gatepass.Status.PENDING_L1
            ).filter(
                Q(
                    category=Gatepass.PassCategory.EMPLOYEE_OUT,
                    l1_assigned_approver=user,
                )
                | (
                    ~Q(category=Gatepass.PassCategory.EMPLOYEE_OUT)
                    & Q(from_department=user.department)
                )
            )
        elif user.role == user.Role.HR:
            pending_approvals = Gatepass.objects.filter(
                status=Gatepass.Status.PENDING_L2
            ).filter(
                ~Q(
                    category=Gatepass.PassCategory.EMPLOYEE_OUT,
                    l2_assigned_approver__isnull=False,
                )
                | Q(l2_assigned_approver=user)
            )
        elif user.role == user.Role.LOGISTICS:
            pending_approvals = Gatepass.objects.filter(
                status=Gatepass.Status.PENDING_L1
            ).filter(
                Q(
                    category=Gatepass.PassCategory.EMPLOYEE_OUT,
                    l1_assigned_approver=user,
                )
                | ~Q(category=Gatepass.PassCategory.EMPLOYEE_OUT)
            )
        else:
            pending_l1 = Gatepass.objects.filter(
                status=Gatepass.Status.PENDING_L1
            ).filter(
                Q(
                    category=Gatepass.PassCategory.EMPLOYEE_OUT,
                    l1_assigned_approver=user,
                )
                | ~Q(category=Gatepass.PassCategory.EMPLOYEE_OUT)
            )
            pending_l2 = Gatepass.objects.filter(
                status=Gatepass.Status.PENDING_L2
            ).filter(
                ~Q(
                    category=Gatepass.PassCategory.EMPLOYEE_OUT,
                    l2_assigned_approver__isnull=False,
                )
                | Q(l2_assigned_approver=user)
            )
            pending_approvals = pending_l1 | pending_l2

    q = request.GET.get("q", "").strip()
    if q:
        my_passes = my_passes.filter(
            Q(pass_number__icontains=q)
            | Q(person_name__icontains=q)
            | Q(employee_no__icontains=q)
            | Q(host_emp_id__icontains=q)
            | Q(vehicle_no__icontains=q)
            | Q(purpose__icontains=q)
            | Q(from_department__code__icontains=q)
        )

    context = {
        "q": q,
        "my_passes": my_passes[:15],
        "pending_approvals": pending_approvals,
        "ready_count": Gatepass.objects.filter(status=Gatepass.Status.APPROVED).count(),
        "active_count": Gatepass.objects.filter(status=Gatepass.Status.ACTIVE_AT_GATE).count(),
    }
    return render(request, "gatepass/dashboard.html", context)


@login_required
def export_excel_csv(request):
    import csv
    from django.http import HttpResponse

    if not (request.user.is_approver or request.user.is_security or request.user.is_staff):
        raise PermissionDenied("Only Approvers, HR/Time Office, Security, or Admin can export.")

    q = request.GET.get("q", "").strip()
    qs = Gatepass.objects.select_related("from_department", "prepared_by", "l1_approver", "l2_approver")
    if q:
        qs = qs.filter(
            Q(pass_number__icontains=q)
            | Q(person_name__icontains=q)
            | Q(employee_no__icontains=q)
            | Q(host_emp_id__icontains=q)
            | Q(vehicle_no__icontains=q)
            | Q(purpose__icontains=q)
            | Q(from_department__code__icontains=q)
        )

    response = HttpResponse(content_type="text/csv; charset=utf-8-sig")
    response["Content-Disposition"] = 'attachment; filename="mitsuba_gatepasses_excel.csv"'
    writer = csv.writer(response)
    writer.writerow([
        "Pass No.", "Date", "System", "Category", "Visitor Type", "Name",
        "Emp No.", "Host Emp ID", "Department", "Shift Detail", "Validity",
        "Phone", "Email", "Visit / Destination", "Purpose", "By Van / Car No.",
        "Km Out", "Km In", "Status", "Prepared By", "L1 Approver", "L2 Approver",
    ])
    for gp in qs:
        writer.writerow([
            gp.pass_number,
            gp.date.strftime("%d/%m/%Y") if gp.date else "",
            gp.system_type,
            gp.get_category_display(),
            gp.get_visitor_type_display() if gp.category == Gatepass.PassCategory.VISITOR else "",
            gp.person_name,
            gp.employee_no,
            gp.host_emp_id,
            gp.from_department.code if gp.from_department else "",
            gp.get_shift_detail_display() if gp.shift_detail else "",
            gp.visitor_validity,
            gp.visitor_phone,
            gp.visitor_email,
            gp.visit_destination,
            gp.purpose,
            gp.vehicle_no,
            gp.km_out or "",
            gp.km_in or "",
            gp.get_status_display(),
            gp.prepared_by.username if gp.prepared_by else "Self-Registered Visitor",
            gp.l1_approver.username if gp.l1_approver else "",
            gp.l2_approver.username if gp.l2_approver else "",
        ])
    return response


def _handle_create(request, form_class, template_name, title):
    form_kwargs = {}
    if form_class is EmployeeOutPassForm:
        form_kwargs["user"] = request.user

    if request.method == "POST":
        form = form_class(request.POST, request.FILES, **form_kwargs)
        if form.is_valid():
            gp = form.save(commit=False)
            gp.prepared_by = request.user if request.user.is_authenticated else None
            if form_class is EmployeeOutPassForm:
                if request.user.role in EmployeeOutPassForm.L1_ROLES:
                    gp.l2_assigned_approver = form.cleaned_data["l2_assigned_approver"]
                    gp.status = Gatepass.Status.PENDING_L2
                elif request.user.role == request.user.Role.HR:
                    gp.status = Gatepass.Status.PENDING_L2
                else:
                    gp.l1_assigned_approver = form.cleaned_data["l1_assigned_approver"]
            gp.save()
            _log_audit(gp, request.user, "CREATED", f"{gp.get_category_display()} submitted", request)
            if gp.has_digital_pass and gp.visitor_email:
                _send_visitor_pass_email(gp, request)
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
    ).filter(
        ~Q(category=Gatepass.PassCategory.EMPLOYEE_OUT, status=Gatepass.Status.PENDING_L1)
        | Q(prepared_by=request.user)
        | Q(l1_assigned_approver=request.user)
    ).filter(
        ~Q(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            l2_assigned_approver__isnull=False,
        )
        | Q(prepared_by=request.user)
        | Q(l2_assigned_approver=request.user)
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
    if not _can_view_pass(request.user, gp):
        raise PermissionDenied("This pending outpass is assigned to another approver.")
    return render(
        request,
        "gatepass/pass_detail.html",
        {"gp": gp, "can_manage_outpass": _can_manage_pending_outpass(request.user, gp)},
    )


@login_required
def edit_employee_out_pass(request, pass_number):
    if request.method == "POST":
        with transaction.atomic():
            gp = get_object_or_404(
                Gatepass.objects.select_for_update(),
                pass_number=pass_number,
                category=Gatepass.PassCategory.EMPLOYEE_OUT,
            )
            if not _can_manage_pending_outpass(request.user, gp):
                raise PermissionDenied(
                    "This outpass cannot be edited by your account at this approval stage."
                )
            form = EmployeeOutPassEditForm(request.POST, instance=gp)
            if form.is_valid():
                previous_status = gp.get_status_display()
                gp = form.save(commit=False)
                gp.requires_l2 = gp.exit_type == Gatepass.ExitType.PERSONAL
                gp.l1_approver = None
                gp.l2_approver = None
                gp.rejection_reason = ""
                gp.status = (
                    Gatepass.Status.PENDING_L2
                    if gp.prepared_by_id
                    and gp.prepared_by.role in {
                        User.Role.HR,
                        User.Role.HOD,
                        User.Role.LOGISTICS,
                        User.Role.ADMIN,
                    }
                    else Gatepass.Status.PENDING_L1
                )
                gp.save()
                _log_audit(
                    gp,
                    request.user,
                    "EDITED",
                    f"Outpass details updated; approval restarted from {gp.get_status_display()} (previously {previous_status}).",
                    request,
                )
                messages.success(request, f"Outpass #{gp.pass_number} updated and returned for approval.")
                if _can_view_pass(request.user, gp):
                    return redirect("gatepass:pass_detail", pass_number=gp.pass_number)
                return redirect("gatepass:dashboard")
    else:
        gp = get_object_or_404(
            Gatepass, pass_number=pass_number, category=Gatepass.PassCategory.EMPLOYEE_OUT
        )
        if not _can_manage_pending_outpass(request.user, gp):
            raise PermissionDenied(
                "This outpass cannot be edited by your account at this approval stage."
            )
        form = EmployeeOutPassEditForm(instance=gp)

    return render(
        request,
        "gatepass/pass_form.html",
        {
            "form": form,
            "title": f"Edit Employee Out Pass #{gp.pass_number}",
            "gp": gp,
            "is_edit": True,
        },
    )


@login_required
@require_POST
def delete_employee_out_pass(request, pass_number):
    with transaction.atomic():
        gp = get_object_or_404(
            Gatepass.objects.select_for_update(),
            pass_number=pass_number,
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
        )
        if not _can_manage_pending_outpass(request.user, gp):
            raise PermissionDenied(
                "This outpass cannot be deleted by your account at this approval stage."
            )

        gp.status = Gatepass.Status.CANCELLED
        gp.save(update_fields=["status"])
        _log_audit(
            gp,
            request.user,
            "CANCELLED",
            "Outpass cancelled by authorized user through delete action; audit history retained.",
            request,
        )
    messages.success(request, f"Outpass #{gp.pass_number} was cancelled. Its audit history has been retained.")
    return redirect("gatepass:pass_detail", pass_number=gp.pass_number)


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
        if (
            gp.category == Gatepass.PassCategory.EMPLOYEE_OUT
            and gp.status == Gatepass.Status.PENDING_L1
            and gp.l1_assigned_approver_id != request.user.id
        ):
            raise PermissionDenied("This outpass is assigned to a different L1 approver.")
        if (
            gp.category == Gatepass.PassCategory.EMPLOYEE_OUT
            and gp.status == Gatepass.Status.PENDING_L2
            and gp.l2_assigned_approver_id
            and gp.l2_assigned_approver_id != request.user.id
        ):
            raise PermissionDenied("This outpass is assigned to a different L2 approver.")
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
