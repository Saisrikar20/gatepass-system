import base64
from django import forms
from django.core.files.base import ContentFile
from .models import Gatepass


class VisitorPassForm(forms.ModelForm):
    webcam_photo_data = forms.CharField(widget=forms.HiddenInput(), required=False)

    class Meta:
        model = Gatepass
        fields = [
            "person_name",
            "visitor_phone",
            "visitor_company",
            "from_department",
            "host_employee",
            "purpose",
            "expected_out_time",
            "expected_return_time",
            "visitor_photo",
        ]
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "expected_out_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.category = Gatepass.PassCategory.VISITOR
        instance.system_type = Gatepass.SystemType.IN_PASS
        b64 = self.cleaned_data.get("webcam_photo_data")
        if b64 and ";base64," in b64:
            _, imgstr = b64.split(";base64,", 1)
            instance.visitor_photo = ContentFile(base64.b64decode(imgstr), name="webcam.jpg")
        if commit:
            instance.save()
        return instance


class EmployeeOutPassForm(forms.ModelForm):
    class Meta:
        model = Gatepass
        fields = [
            "person_name",
            "from_department",
            "exit_type",
            "visit_destination",
            "purpose",
            "vehicle_no",
            "expected_out_time",
            "expected_return_time",
        ]
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "expected_out_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.category = Gatepass.PassCategory.EMPLOYEE_OUT
        instance.system_type = Gatepass.SystemType.OUT_PASS
        instance.requires_l2 = instance.exit_type == Gatepass.ExitType.PERSONAL
        if commit:
            instance.save()
        return instance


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
            "expected_out_time",
            "expected_return_time",
        ]
        labels = {
            "person_name": "Driver Name",
            "vehicle_no": "By Van / Car No.",
        }
        widgets = {
            "purpose": forms.Textarea(attrs={"rows": 2}),
            "expected_out_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
            "expected_return_time": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.category = Gatepass.PassCategory.VEHICLE
        if commit:
            instance.save()
        return instance
