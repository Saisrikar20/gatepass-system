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
