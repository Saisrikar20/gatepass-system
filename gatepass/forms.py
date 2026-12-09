import base64
import binascii
from django import forms
from django.core.files.base import ContentFile
from django.db.models import Q
from accounts.models import User
from .models import Gatepass, VisitorCategory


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
    visitor_category = forms.ModelChoiceField(
        queryset=VisitorCategory.objects.filter(is_active=True),
        required=False,
        label="Visitor Category (Dropdown)",
        empty_label="-- Select Category --",
    )
    custom_visitor_category = forms.CharField(
        required=False,
        label="Or Type Visitor Category",
        widget=forms.TextInput(attrs={"placeholder": "Type custom category (saved to DB)"}),
    )
    visitor_type = forms.CharField(widget=forms.HiddenInput(), required=False)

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
            "visitor_category",
            "custom_visitor_category",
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
            "visitor_photo",
        ]
        labels = {
            "person_name": "Visitor Name",
            "visitor_validity": "Visitor Validity (Time Range)",
            "expected_return_time": "In-Time",
        }
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "visitor_validity": forms.TextInput(attrs={"placeholder": "e.g. 09:30 to 17:30"}),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["visitor_phone"].required = True

    def clean(self):
        cleaned_data = super().clean()
        selected_cat = cleaned_data.get("visitor_category")
        custom_cat = (cleaned_data.get("custom_visitor_category") or "").strip()
        raw_type = (cleaned_data.get("visitor_type") or "").strip()
        if not selected_cat and not custom_cat and not raw_type:
            self.add_error(
                "visitor_category",
                "Please select a Visitor Category or type a custom category.",
            )
        return cleaned_data

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.category = Gatepass.PassCategory.VISITOR
        instance.system_type = Gatepass.SystemType.IN_PASS
        custom_cat = (self.cleaned_data.get("custom_visitor_category") or "").strip()
        selected_cat = self.cleaned_data.get("visitor_category")
        if custom_cat:
            cat_obj, _ = VisitorCategory.objects.get_or_create(name=custom_cat)
            instance.visitor_category = cat_obj
            instance.visitor_type = cat_obj.name
        elif selected_cat:
            instance.visitor_category = selected_cat
            instance.visitor_type = selected_cat.name
        elif not instance.visitor_type:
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
            "shift_detail",
            "visit_destination",
            "purpose",
            "vehicle_no",
            "expected_return_time",
        ]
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
