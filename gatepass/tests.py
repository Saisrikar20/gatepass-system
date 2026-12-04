from django.db import connection
from django.test import TestCase
from django.urls import reverse
from accounts.models import Department, User
from .models import Gatepass


class GatepassSystemTests(TestCase):
    def setUp(self):
        self.dept = Department.objects.create(name="Production", code="PROD")
        self.requester = User.objects.create_user("emp1", password="Password123!", role=User.Role.REQUESTER, department=self.dept)
        self.hod = User.objects.create_user("hod1", password="Password123!", role=User.Role.HOD, department=self.dept)
        self.hr = User.objects.create_user("hr1", password="Password123!", role=User.Role.HR, department=self.dept)
        self.security = User.objects.create_user("sec1", password="Password123!", role=User.Role.SECURITY, department=self.dept)

    def test_sqlite_wal_mode(self):
        with connection.cursor() as cursor:
            mode = cursor.execute("PRAGMA journal_mode;").fetchone()[0]
        self.assertIn(mode.lower(), ("wal", "memory"))

    def test_visitor_gets_digital_pass_employee_does_not(self):
        v = Gatepass.objects.create(
            category=Gatepass.PassCategory.VISITOR,
            from_department=self.dept,
            person_name="John Visitor",
            purpose="Audit",
            prepared_by=self.requester,
        )
        e = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name="emp1",
            purpose="Bank",
            prepared_by=self.requester,
        )
        self.assertTrue(v.has_digital_pass)
        self.assertFalse(e.has_digital_pass)
        self.assertGreaterEqual(v.pass_number, 3100)

    def test_personal_outpass_multilevel_approval_and_rbac(self):
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            exit_type=Gatepass.ExitType.PERSONAL,
            requires_l2=True,
            from_department=self.dept,
            person_name="emp1",
            purpose="Personal work",
            prepared_by=self.requester,
        )
        self.client.force_login(self.requester)
        resp = self.client.post(reverse("gatepass:approve_reject", args=[gp.pass_number]), {"decision": "APPROVE"})
        self.assertEqual(resp.status_code, 403)

        self.client.force_login(self.hod)
        self.client.post(reverse("gatepass:approve_reject", args=[gp.pass_number]), {"decision": "APPROVE"})
        gp.refresh_from_db()
        self.assertEqual(gp.status, Gatepass.Status.PENDING_L2)

        self.client.force_login(self.hr)
        self.client.post(reverse("gatepass:approve_reject", args=[gp.pass_number]), {"decision": "APPROVE"})
        gp.refresh_from_db()
        self.assertEqual(gp.status, Gatepass.Status.APPROVED)

    def test_approver_outpasses_follow_role_specific_approval_flow(self):
        create_data = {
            "person_name": "Approver",
            "from_department": self.dept.pk,
            "exit_type": Gatepass.ExitType.OFFICIAL,
            "purpose": "Personal work",
        }

        self.client.force_login(self.hod)
        hod_response = self.client.post(reverse("gatepass:create_outpass"), create_data)
        self.assertEqual(hod_response.status_code, 302)
        hod_pass = Gatepass.objects.get(prepared_by=self.hod)
        self.assertEqual(hod_pass.status, Gatepass.Status.PENDING_L1)
        self.assertFalse(hod_pass.requires_l2)

        self.client.force_login(self.hod)
        self.client.post(
            reverse("gatepass:approve_reject", args=[hod_pass.pass_number]),
            {"decision": "APPROVE"},
        )
        hod_pass.refresh_from_db()
        self.assertEqual(hod_pass.status, Gatepass.Status.PENDING_L2)
        self.assertEqual(hod_pass.l1_approver, self.hod)
        self.assertIsNone(hod_pass.l2_approver)

        self.client.force_login(self.hr)
        self.client.post(
            reverse("gatepass:approve_reject", args=[hod_pass.pass_number]),
            {"decision": "APPROVE"},
        )
        hod_pass.refresh_from_db()
        self.assertEqual(hod_pass.status, Gatepass.Status.APPROVED)
        self.assertEqual(hod_pass.l2_approver, self.hr)

        self.client.force_login(self.hr)
        hr_response = self.client.post(reverse("gatepass:create_outpass"), create_data)
        self.assertEqual(hr_response.status_code, 302)
        hr_pass = Gatepass.objects.get(prepared_by=self.hr)
        self.assertEqual(hr_pass.status, Gatepass.Status.PENDING_L2)

        self.client.force_login(self.hr)
        self.client.post(
            reverse("gatepass:approve_reject", args=[hr_pass.pass_number]),
            {"decision": "APPROVE"},
        )
        hr_pass.refresh_from_db()
        self.assertEqual(hr_pass.status, Gatepass.Status.APPROVED)
        self.assertIsNone(hr_pass.l1_approver)
        self.assertEqual(hr_pass.l2_approver, self.hr)

    def test_outpass_name_and_department_are_fixed_to_logged_in_user(self):
        other_department = Department.objects.create(name="Logistics", code="LOG")
        for user in (self.requester, self.hod, self.hr):
            with self.subTest(role=user.role):
                self.client.force_login(user)
                response = self.client.get(reverse("gatepass:create_outpass"))
                self.assertTrue(response.context["form"].fields["person_name"].disabled)
                self.assertTrue(response.context["form"].fields["from_department"].disabled)

                self.client.post(
                    reverse("gatepass:create_outpass"),
                    {
                        "person_name": "Forged Name",
                        "from_department": other_department.pk,
                        "exit_type": Gatepass.ExitType.OFFICIAL,
                        "purpose": "Work",
                    },
                )
                gatepass = Gatepass.objects.get(prepared_by=user)
                self.assertEqual(
                    gatepass.person_name,
                    user.get_full_name() or user.username,
                )
                self.assertEqual(gatepass.from_department, user.department)

    def test_back_navigation_for_employee_and_approvers(self):
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name="emp1",
            purpose="Personal work",
            prepared_by=self.requester,
        )

        self.client.force_login(self.requester)
        employee_portal = self.client.get(reverse("gatepass:employee_portal"))
        employee_form = self.client.get(reverse("gatepass:create_outpass"))
        employee_detail = self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number]))
        self.assertContains(employee_portal, reverse("gatepass:dashboard"))
        self.assertContains(employee_form, "Back to Employee Portal")
        self.assertContains(employee_detail, "Back to Employee Portal")

        for approver in (self.hod, self.hr):
            self.client.force_login(approver)
            detail = self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number]))
            self.assertContains(detail, "Back to Approvals")
            self.assertContains(detail, reverse("gatepass:dashboard"))

    def test_visitor_gatepass_hidden_for_employee_and_approvers(self):
        for user in (self.requester, self.hod, self.hr):
            with self.subTest(role=user.role):
                self.client.force_login(user)
                dashboard = self.client.get(reverse("gatepass:dashboard"))
                outpass_form = self.client.get(reverse("gatepass:create_outpass"))
                visitor_portal = self.client.get(reverse("gatepass:visitor_portal"))
                visitor_form = self.client.get(reverse("gatepass:create_visitor"))

                self.assertNotContains(dashboard, "IN: Visitor Gatepass")
                self.assertNotContains(outpass_form, "IN: Visitor Pass")
                self.assertNotContains(visitor_portal, "Register New Visitor")
                self.assertRedirects(visitor_form, reverse("gatepass:dashboard"))
                if user.is_approver:
                    self.assertContains(dashboard, "Pending Approvals Queue")

        self.client.logout()
        self.assertEqual(self.client.get(reverse("gatepass:create_visitor")).status_code, 200)
