import base64
import binascii
import re
from datetime import datetime
from django import forms
from django.core.files.base import ContentFile
from django.core.validators import EmailValidator
from django.db.models import Q
from django.utils import timezone
from accounts.models import User
from .models import Gatepass, Shift, VisitorCategory


L1_APPROVER_ROLES = (User.Role.HOD, User.Role.LOGISTICS, User.Role.ADMIN)


def _l1_approvers_for_department(department_id):
    return User.objects.filter(is_active=True).filter(
        Q(role=User.Role.HOD, department_id=department_id)
        | Q(role__in=[User.Role.LOGISTICS, User.Role.ADMIN])
    ).order_by("username")


def _l2_approvers():
    return User.objects.filter(role=User.Role.HR, is_active=True).order_by("username")


def _configure_l1_approver_field(field, department_id):
    field.queryset = _l1_approvers_for_department(department_id)
    field.label = "Select L1 Approver"
    field.empty_label = "Choose an L1 approver"
    field.required = True


def _configure_l2_approver_field(field):
    field.queryset = _l2_approvers()
    field.label = "Select L2 Approver"
    field.empty_label = "Choose an L2 approver"
    field.required = True


class VisitorPassForm(forms.ModelForm):
    webcam_photo_data = forms.CharField(widget=forms.HiddenInput(), required=False)
    visitor_type = forms.CharField(
        required=True,
        label="Visitor Category",
        widget=forms.TextInput(
            attrs={
                "list": "visitor_category_list",
                "placeholder": "Select or type category...",
                "autocomplete": "off",
            }
        ),
    )

    def clean_webcam_photo_data(self):
        field_name = self.add_prefix("webcam_photo_data")
        if hasattr(self.data, "getlist"):
            values = self.data.getlist(field_name)
        else:
            value = self.data.get(field_name, "")
            values = [value] if isinstance(value, str) else list(value)

        b64 = next((value.strip() for value in reversed(values) if value.strip()), "")
        if not b64:
            return b64
        if ";base64," not in b64:
            raise forms.ValidationError("The captured photo data is invalid.")
        header, imgstr = b64.split(";base64,", 1)
        if not header.startswith("data:image/") or not imgstr:
            raise forms.ValidationError("The captured photo data is invalid.")
        try:
            base64.b64decode(imgstr, validate=True)
        except (binascii.Error, ValueError):
            raise forms.ValidationError("The captured photo data is invalid.")
        return b64

    class Meta:
        model = Gatepass
        fields = [
            "visitor_type",
            "person_name",
            "visitor_phone",
            "visitor_email",
            "visitor_company",
            "from_department",
            "host_emp_id",
            "host_employee",
            "purpose",
            "visitor_validity",
            "expected_return_time",
        ]
        labels = {
            "person_name": "Visitor Name",
            "visitor_company": "From",
            "visitor_validity": "Visitor Validity",
            "expected_return_time": "In-Time",
        }
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "visitor_phone": forms.TextInput(
                attrs={
                    "placeholder": "10-digit mobile number",
                    "pattern": r"\d{10}",
                    "maxlength": "10",
                    "inputmode": "numeric",
                }
            ),
            "visitor_email": forms.EmailInput(attrs={"placeholder": "visitor@example.com"}),
            "visitor_validity": forms.HiddenInput(),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.category_choices = VisitorCategory.objects.filter(is_active=True)
        self.fields["visitor_phone"].required = True
        self.fields["visitor_email"].required = True

    def clean_visitor_type(self):
        val = (self.cleaned_data.get("visitor_type") or "").strip()
        if not val:
            raise forms.ValidationError("Please select or type a Visitor Category.")
        return val

    def clean_visitor_phone(self):
        phone = (self.cleaned_data.get("visitor_phone") or "").strip()
        if not re.fullmatch(r"\d{10}", phone):
            raise forms.ValidationError("Phone number must be exactly 10 digits.")
        return phone

    def clean_visitor_email(self):
        email = (self.cleaned_data.get("visitor_email") or "").strip().lower()
        if email:
            EmailValidator()(email)
        return email

    def clean_visitor_validity(self):
        val = (self.cleaned_data.get("visitor_validity") or "").strip()
        if " to " in val:
            parts = val.split(" to ", 1)
            try:
                start_dt = timezone.make_aware(datetime.strptime(parts[0].strip(), "%d/%m/%Y %H:%M"))
                end_dt = timezone.make_aware(datetime.strptime(parts[1].strip(), "%d/%m/%Y %H:%M"))
            except ValueError:
                return val
            if end_dt <= start_dt:
                raise forms.ValidationError("Validity end time must be after start time.")
            if end_dt <= timezone.localtime():
                raise forms.ValidationError("Validity end time must be in the future.")
        return val

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.category = Gatepass.PassCategory.VISITOR
        instance.system_type = Gatepass.SystemType.IN_PASS
        cat_name = (self.cleaned_data.get("visitor_type") or "").strip()
        if cat_name:
            cat_obj, _ = VisitorCategory.objects.get_or_create(name=cat_name)
            instance.visitor_category = cat_obj
            instance.visitor_type = cat_obj.name
        else:
            instance.visitor_type = Gatepass.VisitorType.VISITOR

        b64 = self.cleaned_data.get("webcam_photo_data")
        if b64 and ";base64," in b64:
            _, imgstr = b64.split(";base64,", 1)
            instance.visitor_photo = ContentFile(base64.b64decode(imgstr), name="webcam.jpg")
        if commit:
            instance.save()
        return instance


class EmployeeOutPassForm(forms.ModelForm):
    L1_ROLES = L1_APPROVER_ROLES

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.fields["exit_type"].required = True
        if user is not None:
            self.initial["person_name"] = user.get_full_name() or user.username
            self.initial["from_department"] = user.department
            self.initial["employee_no"] = user.employee_id
            self.fields["person_name"].disabled = True
            self.fields["from_department"].disabled = True
            if user.role in self.L1_ROLES:
                self.fields.pop("l1_assigned_approver")
                _configure_l2_approver_field(self.fields["l2_assigned_approver"])
            elif user.role == User.Role.HR:
                self.fields.pop("l1_assigned_approver")
                self.fields.pop("l2_assigned_approver")
            else:
                self.fields.pop("l2_assigned_approver")
                _configure_l1_approver_field(
                    self.fields["l1_assigned_approver"], user.department_id
                )

    class Meta:
        model = Gatepass
        fields = [
            "person_name",
            "employee_no",
            "from_department",
            "l1_assigned_approver",
            "l2_assigned_approver",
            "exit_type",
            "shift",
            "shift_detail",
            "visit_destination",
            "purpose",
            "vehicle_no",
            "expected_return_time",
        ]
        labels = {
            "shift": "Shift",
            "shift_detail": "Permission / Leave Type",
        }
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def clean(self):
        cleaned_data = super().clean()
        if self.user is not None and self.user.department_id is None:
            self.add_error(
                "from_department",
                "Your account needs a department assigned before you can submit an out pass.",
            )
        return cleaned_data

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.category = Gatepass.PassCategory.EMPLOYEE_OUT
        instance.system_type = Gatepass.SystemType.OUT_PASS
        instance.requires_l2 = instance.exit_type == Gatepass.ExitType.PERSONAL
        if commit:
            instance.save()
        return instance


class EmployeeOutPassEditForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["exit_type"].required = True
        prepared_by = self.instance.prepared_by
        if prepared_by and prepared_by.role in L1_APPROVER_ROLES:
            self.fields.pop("l1_assigned_approver")
            _configure_l2_approver_field(self.fields["l2_assigned_approver"])
        elif prepared_by and prepared_by.role == User.Role.HR:
            self.fields.pop("l1_assigned_approver")
            self.fields.pop("l2_assigned_approver")
        else:
            self.fields.pop("l2_assigned_approver")
            _configure_l1_approver_field(
                self.fields["l1_assigned_approver"], self.instance.from_department_id
            )

    class Meta:
        model = Gatepass
        fields = [
            "exit_type",
            "shift",
            "shift_detail",
            "visit_destination",
            "purpose",
            "vehicle_no",
            "expected_return_time",
            "l1_assigned_approver",
            "l2_assigned_approver",
        ]
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }


class VehiclePassForm(forms.ModelForm):
    class Meta:
        model = Gatepass
        fields = [
            "system_type",
            "vehicle_no",
            "person_name",
            "from_department",
            "visit_destination",
            "purpose",
            "expected_return_time",
        ]
        labels = {
            "person_name": "Driver Name",
            "vehicle_no": "By Van / Car No.",
        }
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["vehicle_no"].required = True

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.category = Gatepass.PassCategory.VEHICLE
        if commit:
            instance.save()
        return instance
