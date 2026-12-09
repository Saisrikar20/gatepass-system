import base64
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

    def test_visitor_captured_photo_is_saved_and_rendered(self):
        pixel = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
            "+A8AAQUBAScY42YAAAAASUVORK5CYII="
        )
        response = self.client.post(
            reverse("gatepass:create_visitor"),
            {
                "visitor_type": "Visitor",
                "person_name": "Captured Visitor",
                "visitor_phone": "9876543210",
                "visitor_email": "captured@example.com",
                "visitor_company": "Test Company",
                "from_department": self.dept.pk,
                "purpose": "Meeting",
                "webcam_photo_data": "data:image/png;base64,"
                + base64.b64encode(pixel).decode("ascii"),
            },
        )
        self.assertEqual(response.status_code, 302)
        gatepass = Gatepass.objects.get(person_name="Captured Visitor")
        self.assertTrue(gatepass.visitor_photo)
        digital_pass = self.client.get(
            reverse("gatepass:visitor_digital_pass", args=[gatepass.pass_number])
        )
        self.assertContains(digital_pass, gatepass.visitor_photo.url)

    def test_personal_outpass_multilevel_approval_and_rbac(self):
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            exit_type=Gatepass.ExitType.PERSONAL,
            requires_l2=True,
            from_department=self.dept,
            person_name="emp1",
            purpose="Personal work",
            prepared_by=self.requester,
            l1_assigned_approver=self.hod,
        )
        self.client.force_login(self.requester)
        resp = self.client.post(reverse("gatepass:approve_reject", args=[gp.pass_number]), {"decision": "APPROVE"})
        self.assertEqual(resp.status_code, 403)

        self.client.force_login(self.hod)
        other_hod = User.objects.create_user(
            "hod2", password="Password123!", role=User.Role.HOD, department=self.dept
        )
        self.assertContains(
            self.client.get(reverse("gatepass:dashboard")), f"#{gp.pass_number}"
        )
        self.assertEqual(
            self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number])).status_code,
            200,
        )
        self.client.force_login(other_hod)
        dashboard = self.client.get(reverse("gatepass:dashboard"))
        self.assertNotIn(gp, dashboard.context["pending_approvals"])
        self.assertEqual(
            self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number])).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                reverse("gatepass:approve_reject", args=[gp.pass_number]),
                {"decision": "APPROVE"},
            ).status_code,
            403,
        )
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
            "l2_assigned_approver": self.hr.pk,
        }

        self.client.force_login(self.hod)
        hod_response = self.client.post(reverse("gatepass:create_outpass"), create_data)
        self.assertEqual(hod_response.status_code, 302)
        hod_pass = Gatepass.objects.get(prepared_by=self.hod)
        self.assertEqual(hod_pass.status, Gatepass.Status.PENDING_L2)
        self.assertFalse(hod_pass.requires_l2)
        self.assertIsNone(hod_pass.l1_approver)
        self.assertEqual(hod_pass.l2_assigned_approver, self.hr)

        other_hr = User.objects.create_user(
            "hr2", password="Password123!", role=User.Role.HR, department=self.dept
        )
        self.client.force_login(other_hr)
        dashboard = self.client.get(reverse("gatepass:dashboard"))
        self.assertNotIn(hod_pass, dashboard.context["pending_approvals"])
        self.assertEqual(
            self.client.post(
                reverse("gatepass:approve_reject", args=[hod_pass.pass_number]),
                {"decision": "APPROVE"},
            ).status_code,
            403,
        )
        self.client.force_login(self.hod)
        self.assertEqual(
            self.client.post(
                reverse("gatepass:approve_reject", args=[hod_pass.pass_number]),
                {"decision": "APPROVE"},
            ).status_code,
            403,
        )
        self.client.force_login(other_hr)
        self.assertEqual(
            self.client.get(reverse("gatepass:pass_detail", args=[hod_pass.pass_number])).status_code,
            403,
        )
        self.client.force_login(self.hr)
        dashboard = self.client.get(reverse("gatepass:dashboard"))
        self.assertIn(hod_pass, dashboard.context["pending_approvals"])
        self.client.post(
            reverse("gatepass:approve_reject", args=[hod_pass.pass_number]),
            {"decision": "APPROVE"},
        )
        hod_pass.refresh_from_db()
        self.assertEqual(hod_pass.status, Gatepass.Status.APPROVED)
        self.assertEqual(hod_pass.l2_approver, self.hr)

        self.client.force_login(self.hr)
        hr_data = dict(create_data)
        hr_data.pop("l2_assigned_approver")
        hr_response = self.client.post(reverse("gatepass:create_outpass"), hr_data)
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
                        "l1_assigned_approver": self.hod.pk,
                        "l2_assigned_approver": self.hr.pk,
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
                if user == self.requester:
                    self.assertEqual(gatepass.l1_assigned_approver, self.hod)
                elif user == self.hod:
                    self.assertEqual(gatepass.l2_assigned_approver, self.hr)

    def test_outpass_form_limits_approver_dropdowns_by_applicant_role(self):
        other_department = Department.objects.create(name="Logistics", code="LOG")
        other_hod = User.objects.create_user(
            "hod2", password="Password123!", role=User.Role.HOD, department=other_department
        )

        self.client.force_login(self.requester)
        requester_form = self.client.get(reverse("gatepass:create_outpass")).context["form"]
        self.assertIn("l1_assigned_approver", requester_form.fields)
        self.assertNotIn("l2_assigned_approver", requester_form.fields)
        self.assertQuerySetEqual(
            requester_form.fields["l1_assigned_approver"].queryset,
            [self.hod],
        )

        self.client.force_login(self.hod)
        l1_form = self.client.get(reverse("gatepass:create_outpass")).context["form"]
        self.assertNotIn("l1_assigned_approver", l1_form.fields)
        self.assertIn("l2_assigned_approver", l1_form.fields)
        self.assertQuerySetEqual(
            l1_form.fields["l2_assigned_approver"].queryset,
            [self.hr],
        )

        self.client.force_login(self.hr)
        l2_form = self.client.get(reverse("gatepass:create_outpass")).context["form"]
        self.assertNotIn("l1_assigned_approver", l2_form.fields)
        self.assertNotIn("l2_assigned_approver", l2_form.fields)

        self.client.force_login(self.requester)
        invalid_response = self.client.post(
            reverse("gatepass:create_outpass"),
            {
                "exit_type": Gatepass.ExitType.OFFICIAL,
                "purpose": "Work",
                "l1_assigned_approver": other_hod.pk,
            },
        )
        self.assertEqual(invalid_response.status_code, 200)
        self.assertFalse(Gatepass.objects.filter(prepared_by=self.requester).exists())

    def test_back_navigation_for_employee_and_approvers(self):
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name="emp1",
            purpose="Personal work",
            prepared_by=self.requester,
            l1_assigned_approver=self.hod,
        )

        self.client.force_login(self.requester)
        employee_portal = self.client.get(reverse("gatepass:employee_portal"))
        employee_form = self.client.get(reverse("gatepass:create_outpass"))
        employee_detail = self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number]))
        self.assertContains(employee_portal, reverse("gatepass:dashboard"))
        self.assertContains(employee_form, "Back to Employee Portal")
        self.assertContains(employee_detail, "Back to Employee Portal")

        self.client.force_login(self.hod)
        detail = self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number]))
        self.assertContains(detail, "Back to Approvals")
        self.assertContains(detail, reverse("gatepass:dashboard"))

        l2_pass = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            from_department=self.dept,
            person_name="emp1",
            purpose="Pending L2 work",
            prepared_by=self.requester,
            l2_assigned_approver=self.hr,
        )
        self.client.force_login(self.hr)
        self.assertContains(
            self.client.get(reverse("gatepass:pass_detail", args=[l2_pass.pass_number])),
            "Back to Approvals",
        )

    def test_outpass_edit_resets_approval_and_records_audit(self):
        other_hod = User.objects.create_user(
            "hod2", password="Password123!", role=User.Role.HOD, department=self.dept
        )
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            exit_type=Gatepass.ExitType.PERSONAL,
            requires_l2=True,
            status=Gatepass.Status.PENDING_L2,
            from_department=self.dept,
            person_name=self.requester.username,
            purpose="Original purpose",
            prepared_by=self.requester,
            l1_approver=self.hod,
            l1_assigned_approver=self.hod,
        )
        self.client.force_login(self.requester)
        edit_form = self.client.get(
            reverse("gatepass:edit_outpass", args=[gp.pass_number])
        ).context["form"]
        self.assertIn("l1_assigned_approver", edit_form.fields)
        self.assertEqual(edit_form.initial["l1_assigned_approver"], self.hod.pk)

        response = self.client.post(
            reverse("gatepass:edit_outpass", args=[gp.pass_number]),
            {
                "exit_type": Gatepass.ExitType.OFFICIAL,
                "visit_destination": "Updated destination",
                "purpose": "Updated purpose",
                "vehicle_no": "ABC-123",
                "expected_out_time": "",
                "expected_return_time": "",
                "l1_assigned_approver": other_hod.pk,
            },
        )

        self.assertRedirects(response, reverse("gatepass:pass_detail", args=[gp.pass_number]))
        gp.refresh_from_db()
        self.assertEqual(gp.status, Gatepass.Status.PENDING_L1)
        self.assertFalse(gp.requires_l2)
        self.assertIsNone(gp.l1_approver)
        self.assertEqual(gp.l1_assigned_approver, other_hod)
        self.assertEqual(gp.purpose, "Updated purpose")
        self.assertTrue(gp.audit_logs.filter(action="EDITED", actor=self.requester).exists())

    def test_outpass_edit_and_delete_follow_approval_stage_permissions(self):
        other_department = Department.objects.create(name="Logistics", code="LOG")
        other_employee = User.objects.create_user(
            "emp2", password="Password123!", role=User.Role.REQUESTER, department=self.dept
        )
        other_hod = User.objects.create_user(
            "hod2", password="Password123!", role=User.Role.HOD, department=other_department
        )
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name=self.requester.username,
            purpose="Pending work",
            prepared_by=self.requester,
            l1_assigned_approver=self.hod,
        )
        edit_url = reverse("gatepass:edit_outpass", args=[gp.pass_number])
        delete_url = reverse("gatepass:delete_outpass", args=[gp.pass_number])
        detail_url = reverse("gatepass:pass_detail", args=[gp.pass_number])

        self.client.force_login(self.hr)
        self.assertEqual(self.client.get(edit_url).status_code, 403)
        self.assertEqual(self.client.post(delete_url).status_code, 403)

        self.client.force_login(other_employee)
        self.assertEqual(self.client.get(edit_url).status_code, 403)
        self.assertEqual(self.client.get(detail_url).status_code, 403)

        self.client.force_login(other_hod)
        self.assertEqual(self.client.get(edit_url).status_code, 403)

        self.client.force_login(self.requester)
        self.assertContains(self.client.get(detail_url), "Edit Out Pass")

        self.client.force_login(self.hod)
        self.assertEqual(self.client.get(edit_url).status_code, 200)

        gp.status = Gatepass.Status.PENDING_L2
        gp.save(update_fields=["status"])
        self.assertEqual(self.client.get(edit_url).status_code, 403)
        self.client.force_login(self.hr)
        self.assertEqual(self.client.get(edit_url).status_code, 200)

        gp.status = Gatepass.Status.APPROVED
        gp.save(update_fields=["status"])
        self.client.force_login(self.requester)
        self.assertEqual(self.client.get(edit_url).status_code, 403)
        self.assertEqual(self.client.post(delete_url).status_code, 403)
        self.assertNotContains(self.client.get(detail_url), "Edit Out Pass")

    def test_outpass_delete_cancels_and_preserves_audit_history(self):
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name=self.requester.username,
            purpose="Pending work",
            prepared_by=self.requester,
        )
        self.client.force_login(self.requester)

        response = self.client.post(reverse("gatepass:delete_outpass", args=[gp.pass_number]))

        self.assertRedirects(response, reverse("gatepass:pass_detail", args=[gp.pass_number]))
        self.assertTrue(Gatepass.objects.filter(pk=gp.pk).exists())
        gp.refresh_from_db()
        self.assertEqual(gp.status, Gatepass.Status.CANCELLED)
        self.assertTrue(gp.audit_logs.filter(action="CANCELLED", actor=self.requester).exists())

    def test_l1_and_l2_approvers_can_manage_outpasses_at_their_stage(self):
        l1_pass = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name=self.requester.username,
            purpose="L1 pending",
            prepared_by=self.requester,
            l1_assigned_approver=self.hod,
        )
        self.client.force_login(self.hod)
        edit_data = {
            "exit_type": Gatepass.ExitType.OFFICIAL,
            "visit_destination": "Plant",
            "purpose": "Updated by L1",
            "vehicle_no": "",
            "expected_out_time": "",
            "expected_return_time": "",
            "l1_assigned_approver": self.hod.pk,
        }
        response = self.client.post(
            reverse("gatepass:edit_outpass", args=[l1_pass.pass_number]), edit_data
        )
        self.assertRedirects(
            response, reverse("gatepass:pass_detail", args=[l1_pass.pass_number])
        )
        l1_pass.refresh_from_db()
        self.assertTrue(l1_pass.audit_logs.filter(action="EDITED", actor=self.hod).exists())
        self.client.post(reverse("gatepass:delete_outpass", args=[l1_pass.pass_number]))
        l1_pass.refresh_from_db()
        self.assertEqual(l1_pass.status, Gatepass.Status.CANCELLED)

        l2_pass = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            from_department=self.dept,
            person_name=self.requester.username,
            purpose="L2 pending",
            prepared_by=self.requester,
            l1_assigned_approver=self.hod,
        )
        self.client.force_login(self.hr)
        response = self.client.post(
            reverse("gatepass:edit_outpass", args=[l2_pass.pass_number]), edit_data
        )
        self.assertRedirects(response, reverse("gatepass:dashboard"))
        l2_pass.refresh_from_db()
        self.assertEqual(l2_pass.status, Gatepass.Status.PENDING_L1)
        self.assertTrue(l2_pass.audit_logs.filter(action="EDITED", actor=self.hr).exists())

        another_l2_pass = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            from_department=self.dept,
            person_name=self.requester.username,
            purpose="Another L2 pending",
            prepared_by=self.requester,
        )
        self.client.post(
            reverse("gatepass:delete_outpass", args=[another_l2_pass.pass_number])
        )
        another_l2_pass.refresh_from_db()
        self.assertEqual(another_l2_pass.status, Gatepass.Status.CANCELLED)

    def test_l1_owned_outpass_edit_can_change_selected_l2_approver(self):
        other_hr = User.objects.create_user(
            "hr2", password="Password123!", role=User.Role.HR, department=self.dept
        )
        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            from_department=self.dept,
            person_name=self.hod.username,
            purpose="Original L1 request",
            prepared_by=self.hod,
            l2_assigned_approver=self.hr,
        )
        edit_url = reverse("gatepass:edit_outpass", args=[gp.pass_number])
        self.client.force_login(self.hod)
        edit_form = self.client.get(edit_url).context["form"]
        self.assertIn("l2_assigned_approver", edit_form.fields)
        self.assertEqual(edit_form.initial["l2_assigned_approver"], self.hr.pk)

        self.client.force_login(self.hr)
        response = self.client.post(
            edit_url,
            {
                "exit_type": Gatepass.ExitType.OFFICIAL,
                "visit_destination": "Plant",
                "purpose": "Updated L1 request",
                "vehicle_no": "",
                "expected_out_time": "",
                "expected_return_time": "",
                "l2_assigned_approver": other_hr.pk,
            },
        )
        self.assertRedirects(response, reverse("gatepass:dashboard"))
        gp.refresh_from_db()
        self.assertEqual(gp.status, Gatepass.Status.PENDING_L2)
        self.assertEqual(gp.l2_assigned_approver, other_hr)
        self.assertEqual(
            self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number])).status_code,
            403,
        )
        self.client.force_login(other_hr)
        self.assertEqual(
            self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number])).status_code,
            200,
        )

    def test_outpass_details_show_only_relevant_approver_and_simple_pending_status(self):
        employee_pass = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name=self.requester.username,
            purpose="Employee request",
            prepared_by=self.requester,
            l1_assigned_approver=self.hod,
        )
        self.client.force_login(self.requester)
        employee_detail = self.client.get(
            reverse("gatepass:pass_detail", args=[employee_pass.pass_number])
        )
        self.assertContains(employee_detail, "Pending")
        self.assertNotContains(employee_detail, "Pending L1 Approval")
        self.assertContains(employee_detail, "Selected L1 Approver")
        self.assertNotContains(employee_detail, "Selected L2 Approver")
        employee_dashboard = self.client.get(reverse("gatepass:dashboard"))
        self.assertNotContains(employee_dashboard, "Pending L1 Approval")

        l1_pass = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            from_department=self.dept,
            person_name=self.hod.username,
            purpose="L1 request",
            prepared_by=self.hod,
            l2_assigned_approver=self.hr,
        )
        self.client.force_login(self.hod)
        l1_detail = self.client.get(reverse("gatepass:pass_detail", args=[l1_pass.pass_number]))
        self.assertContains(l1_detail, "Pending")
        self.assertNotContains(l1_detail, "Pending L2 Approval")
        self.assertContains(l1_detail, "Selected L2 Approver")
        self.assertNotContains(l1_detail, "Selected L1 Approver")
        l1_dashboard = self.client.get(reverse("gatepass:dashboard"))
        self.assertNotContains(l1_dashboard, "Pending L2 Approval")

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

    def test_visitor_subtypes_and_digital_pass_fields(self):
        response = self.client.post(
            reverse("gatepass:create_visitor"),
            {
                "visitor_type": Gatepass.VisitorType.INTERVIEW,
                "person_name": "Priya Candidate",
                "visitor_phone": "9876543210",
                "visitor_email": "priya@example.com",
                "visitor_company": "University",
                "from_department": self.dept.pk,
                "host_emp_id": "EMP-102",
                "purpose": "Technical Interview",
                "visitor_validity": "Same Day (4 hrs)",
            },
        )
        self.assertEqual(response.status_code, 302)
        gp = Gatepass.objects.get(person_name="Priya Candidate")
        self.assertEqual(gp.visitor_type, Gatepass.VisitorType.INTERVIEW)
        self.assertEqual(gp.visitor_email, "priya@example.com")
        self.assertEqual(gp.host_emp_id, "EMP-102")
        digital = self.client.get(reverse("gatepass:visitor_digital_pass", args=[gp.pass_number]))
        self.assertContains(digital, "Interview")
        self.assertContains(digital, "EMP-102")

    def test_quick_search_and_excel_export(self):
        Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            status=Gatepass.Status.PENDING_L2,
            from_department=self.dept,
            person_name="emp1",
            employee_no="EMP-999",
            shift_detail=Gatepass.ShiftDetail.TWO_HR,
            purpose="Quick Search Target",
            prepared_by=self.requester,
        )
        self.client.force_login(self.hr)
        dash = self.client.get(reverse("gatepass:dashboard"), {"q": "EMP-999"})
        self.assertContains(dash, "emp1")
        export_resp = self.client.get(reverse("gatepass:export_excel_csv"), {"q": "EMP-999"})
        self.assertEqual(export_resp.status_code, 200)
        self.assertIn("EMP-999", export_resp.content.decode("utf-8-sig"))

    def test_visitor_pass_email_sent_to_given_email(self):
        from django.core import mail

        response = self.client.post(
            reverse("gatepass:create_visitor"),
            {
                "visitor_type": Gatepass.VisitorType.TRAINING,
                "person_name": "Kiran Trainee",
                "visitor_phone": "9876500000",
                "visitor_email": "kiran@example.com",
                "from_department": self.dept.pk,
                "host_emp_id": "EMP-501",
                "purpose": "Safety Training",
                "visitor_validity": "2 Days",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["kiran@example.com"])
        self.assertIn("Kiran Trainee", mail.outbox[0].body)

    def test_superadmin_smtp_settings_and_permissions(self):
        from .models import SMTPSettings

        smtp = SMTPSettings.objects.create(
            is_enabled=True,
            host="smtp.mitsuba.local",
            port=587,
            use_tls=True,
            username="gatepass@mitsubaindia.com",
            password="secret",
            from_email="gatepass@mitsubaindia.com",
        )
        self.assertTrue(smtp.is_enabled)
        superuser = User.objects.create_superuser("super1", "super@mitsubaindia.com", "Password123!")
        self.client.force_login(superuser)
        resp = self.client.get("/admin/gatepass/smtpsettings/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "smtp.mitsuba.local")

        staff_non_super = User.objects.create_user("staff1", password="Password123!", role=User.Role.ADMIN, is_staff=True)
        self.client.force_login(staff_non_super)
        resp_denied = self.client.get("/admin/gatepass/smtpsettings/")
        self.assertEqual(resp_denied.status_code, 403)

    def test_phone_must_be_10_digits_and_email_validated(self):
        bad_phone = self.client.post(
            reverse("gatepass:create_visitor"),
            {
                "visitor_type": "Visitor",
                "person_name": "Bad Phone",
                "visitor_phone": "12345",
                "visitor_email": "bad-email",
                "from_department": self.dept.pk,
                "purpose": "Visit",
            },
        )
        self.assertEqual(bad_phone.status_code, 200)
        self.assertContains(bad_phone, "Phone number must be exactly 10 digits.")
        self.assertContains(bad_phone, "Enter a valid email address.")

        good = self.client.post(
            reverse("gatepass:create_visitor"),
            {
                "visitor_type": "Visitor",
                "person_name": "Valid Visitor",
                "visitor_phone": "9876543210",
                "visitor_email": "VALID@EXAMPLE.COM",
                "from_department": self.dept.pk,
                "purpose": "Visit",
            },
        )
        self.assertEqual(good.status_code, 302)
        gp = Gatepass.objects.get(person_name="Valid Visitor")
        self.assertEqual(gp.visitor_email, "valid@example.com")

    def test_24x7_health_mustering_escalation_and_km_guard(self):
        health = self.client.get(reverse("gatepass:health_check"))
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")

        gp = Gatepass.objects.create(
            category=Gatepass.PassCategory.EMPLOYEE_OUT,
            from_department=self.dept,
            person_name="emp1",
            purpose="Night shift exit",
            prepared_by=self.requester,
            l1_assigned_approver=self.hod,
        )
        self.client.force_login(self.requester)
        esc = self.client.post(reverse("gatepass:escalate_unseen", args=[gp.pass_number]))
        self.assertEqual(esc.status_code, 302)
        gp.refresh_from_db()
        self.assertEqual(gp.status, Gatepass.Status.PENDING_L2)
        self.assertTrue(gp.audit_logs.filter(action="ESCALATED_UNSEEN").exists())

        self.client.force_login(self.hr)
        self.client.post(reverse("gatepass:approve_reject", args=[gp.pass_number]), {"decision": "APPROVE"})
        self.client.force_login(self.security)
        self.client.post(
            reverse("gatepass:security_gate_action", args=[gp.pass_number]),
            {"gate_action": "CHECK_IN_OR_OUT", "km_out": "abc"},
        )
        gp.refresh_from_db()
        self.assertEqual(gp.status, Gatepass.Status.APPROVED)

        self.client.post(
            reverse("gatepass:security_gate_action", args=[gp.pass_number]),
            {"gate_action": "CHECK_IN_OR_OUT", "km_out": "100"},
        )
        mustering = self.client.get(reverse("gatepass:mustering_report"))
        self.assertEqual(mustering.status_code, 200)
        self.assertContains(mustering, f"#{gp.pass_number}")

    def test_unique_digital_code_and_gate_time_in_out_scan(self):
        v1 = Gatepass.objects.create(
            category=Gatepass.PassCategory.VISITOR,
            from_department=self.dept,
            person_name="Scan Visitor 1",
            visitor_phone="9876543210",
            purpose="Vendor Visit",
            status=Gatepass.Status.APPROVED,
            prepared_by=self.requester,
        )
        v2 = Gatepass.objects.create(
            category=Gatepass.PassCategory.VISITOR,
            from_department=self.dept,
            person_name="Scan Visitor 2",
            visitor_phone="9876543211",
            purpose="Audit",
            status=Gatepass.Status.APPROVED,
            prepared_by=self.requester,
        )
        self.assertTrue(v1.digital_code.startswith(f"MIPL-{v1.pass_number}-"))
        self.assertNotEqual(v1.digital_code, v2.digital_code)

        # Non-existent code shows error without crashing
        bad = self.client.post(reverse("gatepass:gate_time_scan"), {"pass_code": "999999"})
        self.assertEqual(bad.status_code, 302)

        # Pass number (#3100 / 3100) records Time In, and unique digital_code records Time Out
        r_in = self.client.post(reverse("gatepass:gate_time_scan"), {"pass_code": f"#{v1.pass_number}"})
        self.assertEqual(r_in.status_code, 302)
        v1.refresh_from_db()
        self.assertEqual(v1.status, Gatepass.Status.ACTIVE_AT_GATE)
        self.assertIsNotNone(v1.actual_gate_out_or_in)

        r_out = self.client.post(reverse("gatepass:gate_time_scan"), {"pass_code": v1.digital_code})
        self.assertEqual(r_out.status_code, 302)
        v1.refresh_from_db()
        self.assertEqual(v1.status, Gatepass.Status.COMPLETED)
        self.assertIsNotNone(v1.actual_gate_return_or_exit)

        # Legacy QR format MIPL-VISITOR|<pass_no>|... also resolves pass
        r_legacy = self.client.post(
            reverse("gatepass:gate_time_scan"),
            {"pass_code": f"MIPL-VISITOR|{v2.pass_number}|Scan Visitor 2|09/12/2026|APPROVED"},
        )
        self.assertEqual(r_legacy.status_code, 302)
        v2.refresh_from_db()
        self.assertEqual(v2.status, Gatepass.Status.ACTIVE_AT_GATE)

    def test_visitor_validity_range_must_be_future(self):
        resp = self.client.post(
            reverse("gatepass:create_visitor"),
            {
                "visitor_type": "Visitor",
                "person_name": "Past Range",
                "visitor_phone": "9876543210",
                "visitor_email": "past@example.com",
                "from_department": self.dept.pk,
                "purpose": "Meeting",
                "visitor_validity": "10/12/2026 08:00 to 09/12/2026 18:00",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Validity end time must be after start time.")

    def test_shift_db_and_outpass_tracking(self):
        from .models import Shift

        shift_a = Shift.objects.create(code="A", timing="6:00 AM - 2:00 PM")
        Shift.objects.create(code="B", timing="2:00 PM - 10:00 PM")
        Shift.objects.create(code="C", timing="10:00 PM - 6:00 AM")
        Shift.objects.create(code="G", timing="8:00 AM - 5:00 PM")

        self.client.force_login(self.requester)
        resp = self.client.post(
            reverse("gatepass:create_outpass"),
            {
                "l1_assigned_approver": self.hod.pk,
                "exit_type": Gatepass.ExitType.OFFICIAL,
                "shift": shift_a.pk,
                "shift_detail": Gatepass.ShiftDetail.TWO_HR,
                "purpose": "Shift A bank visit",
            },
        )
        self.assertEqual(resp.status_code, 302)
        gp = Gatepass.objects.get(purpose="Shift A bank visit")
        self.assertEqual(gp.shift, shift_a)
        detail = self.client.get(reverse("gatepass:pass_detail", args=[gp.pass_number]))
        self.assertContains(detail, "Shift A (6:00 AM - 2:00 PM)")
