from django.test import TestCase, Client
from django.urls import reverse
from django.contrib.auth import get_user_model
from resources.models import CloudResource
from policies.models import AccessPolicy

User = get_user_model()

class DashboardAccessCheckTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.employee = User.objects.create_user(
            email="employee@test.com",
            password="Password123!",
            role="EMPLOYEE",
            fullname="Test Employee",
            status="Active"
        )
        self.manager = User.objects.create_user(
            email="manager@test.com",
            password="Password123!",
            role="Manager",
            fullname="Test Manager",
            status="Active"
        )
        self.resource = CloudResource.objects.create(
            resource_name="Test Resource",
            resource_type="Database",
            sensitivity="High",
            resource_path="https://db.internal/test"
        )

    def test_employee_access_check_allow(self):
        AccessPolicy.objects.create(
            resource=self.resource,
            role="Employee",
            action="OPEN",
            decision="ALLOW"
        )
        self.client.login(username="employee@test.com", password="Password123!")

        response = self.client.post(reverse("access_check"), {
            "resource_id": self.resource.id,
            "action": "OPEN"
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["decision"], "ALLOW")
        self.assertEqual(data["action"], "OPEN")
        self.assertEqual(data["resource_name"], "Test Resource")
        self.assertEqual(data["resource_path"], "https://db.internal/test")

    def test_employee_access_check_deny(self):
        self.client.login(username="employee@test.com", password="Password123!")

        response = self.client.post(reverse("access_check"), {
            "resource_id": self.resource.id,
            "action": "DELETE"
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["decision"], "DENY")
        self.assertIsNone(data.get("resource_path"))

    def test_manager_access_check_allow(self):
        AccessPolicy.objects.create(
            resource=self.resource,
            role="Manager",
            action="UPDATE",
            decision="ALLOW"
        )
        self.client.login(username="manager@test.com", password="Password123!")

        response = self.client.post(reverse("access_check"), {
            "resource_id": self.resource.id,
            "action": "UPDATE"
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["decision"], "ALLOW")
        self.assertEqual(data["action"], "UPDATE")


class ManagerModuleTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_user(
            email="admin@test.com",
            password="AdminPassword123!",
            role="Administrator",
            fullname="System Administrator",
            status="Active",
            is_superuser=True,
            is_staff=True
        )
        self.manager1 = User.objects.create_user(
            email="manager1@test.com",
            password="ManagerPassword123!",
            role="Manager",
            fullname="Manager One",
            status="Active"
        )
        self.manager2 = User.objects.create_user(
            email="manager2@test.com",
            password="ManagerPassword123!",
            role="Manager",
            fullname="Manager Two",
            status="Active"
        )
        self.emp1 = User.objects.create_user(
            email="emp1@test.com",
            password="EmpPassword123!",
            role="EMPLOYEE",
            fullname="Employee Alpha",
            status="Active"
        )
        self.emp2 = User.objects.create_user(
            email="emp2@test.com",
            password="EmpPassword123!",
            role="EMPLOYEE",
            fullname="Employee Beta",
            status="Active"
        )
        self.resource1 = CloudResource.objects.create(
            resource_name="App Server AWS",
            resource_type="Application",
            sensitivity="Medium",
            resource_path="/app/aws"
        )
        self.resource2 = CloudResource.objects.create(
            resource_name="Secure DB Azure",
            resource_type="Database",
            sensitivity="Critical",
            resource_path="/db/azure"
        )

    def test_manager_dashboard_renders_with_real_records(self):
        from dashboard.models import TeamProject, AccessRequest
        project = TeamProject.objects.create(
            name="Security Engineering",
            manager=self.manager1,
            description="Zero trust security rollout"
        )
        project.members.add(self.emp1)
        project.resources.add(self.resource1)

        AccessRequest.objects.create(
            user=self.manager1,
            resource=self.resource2,
            action="OPEN",
            business_reason="Need to audit Azure database",
            status="Pending"
        )

        self.client.login(username="manager1@test.com", password="ManagerPassword123!")
        response = self.client.get(reverse("manager_dashboard"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("managed_projects", response.context)
        self.assertEqual(response.context["managed_projects"].count(), 1)
        self.assertEqual(response.context["total_team"], 1)
        self.assertEqual(response.context["pending_requests_count"], 1)

    def test_manager_team_project_crud_and_prevent_duplicates(self):
        from dashboard.models import TeamProject
        self.client.login(username="manager1@test.com", password="ManagerPassword123!")

        # Create project
        create_resp = self.client.post(reverse("manager_team_create"), {
            "name": "Audit Team",
            "description": "Internal auditing"
        })
        self.assertEqual(create_resp.status_code, 302)
        project = TeamProject.objects.get(name="Audit Team", manager=self.manager1)

        # Assign member
        assign_resp = self.client.post(reverse("manager_assign_member", args=[project.id]), {
            "member_id": self.emp1.id
        })
        self.assertEqual(assign_resp.status_code, 302)
        self.assertTrue(project.members.filter(id=self.emp1.id).exists())

        # Duplicate member assignment should not duplicate
        self.client.post(reverse("manager_assign_member", args=[project.id]), {
            "member_id": self.emp1.id
        })
        self.assertEqual(project.members.filter(id=self.emp1.id).count(), 1)

        # Assign resource
        res_assign = self.client.post(reverse("manager_assign_resource", args=[project.id]), {
            "resource_id": self.resource1.id
        })
        self.assertEqual(res_assign.status_code, 302)
        self.assertTrue(project.resources.filter(id=self.resource1.id).exists())

        # Duplicate resource assignment
        self.client.post(reverse("manager_assign_resource", args=[project.id]), {
            "resource_id": self.resource1.id
        })
        self.assertEqual(project.resources.filter(id=self.resource1.id).count(), 1)

        # Remove member
        rem_m_resp = self.client.post(reverse("manager_remove_member", args=[project.id, self.emp1.id]))
        self.assertEqual(rem_m_resp.status_code, 302)
        self.assertFalse(project.members.filter(id=self.emp1.id).exists())

        # Remove resource
        rem_r_resp = self.client.post(reverse("manager_remove_resource", args=[project.id, self.resource1.id]))
        self.assertEqual(rem_r_resp.status_code, 302)
        self.assertFalse(project.resources.filter(id=self.resource1.id).exists())

    def test_manager_security_restrictions_user_management(self):
        """Managers must NOT create user accounts, change roles, or toggle status."""
        self.client.login(username="manager1@test.com", password="ManagerPassword123!")

        # Attempt to create a user
        resp_create = self.client.post(reverse("user_create"), {
            "email": "hacker@test.com",
            "password": "Password123!",
            "role": "Administrator"
        })
        self.assertEqual(resp_create.status_code, 302)
        self.assertFalse(User.objects.filter(email="hacker@test.com").exists())

        # Attempt to edit a user / promote to Administrator
        resp_edit = self.client.post(reverse("user_edit", args=[self.emp1.id]), {
            "email": self.emp1.email,
            "role": "Administrator"
        })
        self.assertEqual(resp_edit.status_code, 302)
        self.emp1.refresh_from_db()
        self.assertEqual(self.emp1.role, "EMPLOYEE")

        # Attempt to toggle user status
        resp_toggle = self.client.post(reverse("user_toggle_status", args=[self.emp1.id]))
        self.assertEqual(resp_toggle.status_code, 302)
        self.emp1.refresh_from_db()
        self.assertTrue(self.emp1.is_active)

    def test_manager_access_request_and_admin_approval_workflow(self):
        from dashboard.models import AccessRequest
        self.client.login(username="manager1@test.com", password="ManagerPassword123!")

        # Manager requests UPDATE access on resource2
        req_resp = self.client.post(reverse("manager_access_request_create"), {
            "resource_id": self.resource2.id,
            "action": "UPDATE",
            "business_reason": "Quarterly audit updates"
        })
        self.assertEqual(req_resp.status_code, 302)

        access_req = AccessRequest.objects.get(user=self.manager1, resource=self.resource2, action="UPDATE")
        self.assertEqual(access_req.status, "Pending")

        # Manager attempts to approve their own request (should be blocked by @admin_required)
        m_approve_resp = self.client.post(reverse("admin_access_request_approve", args=[access_req.id]), {
            "reviewer_notes": "Self approved"
        })
        self.assertEqual(m_approve_resp.status_code, 302)
        access_req.refresh_from_db()
        self.assertEqual(access_req.status, "Pending")

        # Admin logs in and approves the request
        self.client.login(username="admin@test.com", password="AdminPassword123!")
        admin_app_resp = self.client.post(reverse("admin_access_request_approve", args=[access_req.id]), {
            "reviewer_notes": "Approved for audit period"
        })
        self.assertEqual(admin_app_resp.status_code, 302)

        access_req.refresh_from_db()
        self.assertEqual(access_req.status, "Approved")
        self.assertEqual(access_req.reviewer, self.admin)

        # Verify AccessPolicy was created with ALLOW
        policy = AccessPolicy.objects.filter(
            role="Manager",
            resource=self.resource2,
            action="UPDATE",
            decision="ALLOW"
        ).first()
        self.assertIsNotNone(policy)

    def test_manager_team_activity_scoping(self):
        from dashboard.models import TeamProject
        from monitoring.models import AccessLog

        # Manager 1 manages emp1
        proj1 = TeamProject.objects.create(name="Team Alpha", manager=self.manager1)
        proj1.members.add(self.emp1)

        # Manager 2 manages emp2
        proj2 = TeamProject.objects.create(name="Team Beta", manager=self.manager2)
        proj2.members.add(self.emp2)

        # Create logs
        log_emp1 = AccessLog.objects.create(
            user=self.emp1,
            resource=self.resource1,
            action="OPEN",
            decision="ALLOW",
            reason="Authorized access"
        )
        log_emp2 = AccessLog.objects.create(
            user=self.emp2,
            resource=self.resource2,
            action="UPDATE",
            decision="DENY",
            reason="Blocked access"
        )

        self.client.login(username="manager1@test.com", password="ManagerPassword123!")
        resp = self.client.get(reverse("manager_team_activity"))
        self.assertEqual(resp.status_code, 200)

        logs_in_view = list(resp.context["logs"])
        self.assertIn(log_emp1, logs_in_view)
        self.assertNotIn(log_emp2, logs_in_view)

    def test_manager_reports_and_csv_download(self):
        from dashboard.models import TeamProject
        from monitoring.models import AccessLog

        proj = TeamProject.objects.create(name="Team Alpha", manager=self.manager1)
        proj.members.add(self.emp1)

        AccessLog.objects.create(
            user=self.emp1,
            resource=self.resource1,
            action="OPEN",
            decision="ALLOW",
            reason="Daily check"
        )

        self.client.login(username="manager1@test.com", password="ManagerPassword123!")

        # Reports page
        resp_rep = self.client.get(reverse("manager_reports"))
        self.assertEqual(resp_rep.status_code, 200)
        self.assertEqual(resp_rep.context["total_logs"], 1)
        self.assertEqual(resp_rep.context["allow_count"], 1)

        # CSV Download
        resp_csv = self.client.get(reverse("manager_reports_download_csv"))
        self.assertEqual(resp_csv.status_code, 200)
        self.assertEqual(resp_csv["Content-Type"], "text/csv")
        csv_content = resp_csv.content.decode("utf-8")
        self.assertIn("emp1@test.com", csv_content)
        self.assertNotIn("emp2@test.com", csv_content)


class EmployeeRoleSpecificationTestCase(TestCase):
    """
    Unit & integration tests verifying Requirement 4: Employee Role Specification (4.1 to 4.6 & Restrictions)
    """
    def setUp(self):
        self.client = Client()
        self.employee = User.objects.create_user(
            email="employee_test@technova.com",
            password="EmployeePassword123!",
            role="Employee",
            fullname="Jane Doe",
            phone="EMP-5001",
            status="Active"
        )
        self.manager = User.objects.create_user(
            email="manager_lead@technova.com",
            password="ManagerPassword123!",
            role="Manager",
            fullname="John Manager",
            status="Active"
        )
        self.admin = User.objects.create_superuser(
            email="admin_sec@technova.com",
            password="AdminPassword123!",
            role="Administrator",
            fullname="Alice Admin"
        )

        from resources.models import CloudEnvironment
        self.aws_env = CloudEnvironment.objects.create(name="AWS Simulation East", provider="AWS", status="Active")
        self.azure_env = CloudEnvironment.objects.create(name="Azure Simulation Central", provider="Azure", status="Active")
        self.gcp_env = CloudEnvironment.objects.create(name="GCP Simulation West", provider="GCP", status="Active")

        self.res_doc = CloudResource.objects.create(
            resource_name="Dev Specs",
            resource_type="Document",
            cloud_environment=self.aws_env,
            sensitivity="Medium",
            resource_path="simulated_cloud/documents/dev_specs.txt",
            description="Development Architecture Specs"
        )
        self.res_db = CloudResource.objects.create(
            resource_name="Customer Vault",
            resource_type="Database",
            cloud_environment=self.azure_env,
            sensitivity="Critical",
            resource_path="simulated_cloud/databases/customer_vault.txt",
            description="Confidential Customer DB"
        )

        # Policies
        AccessPolicy.objects.create(role="Employee", resource=self.res_doc, action="OPEN", decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.res_doc, action="DOWNLOAD", decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.res_doc, action="UPDATE", decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.res_doc, action="DELETE", decision="DENY")

        AccessPolicy.objects.create(role="Employee", resource=self.res_db, action="OPEN", decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.res_db, action="DOWNLOAD", decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.res_db, action="UPDATE", decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.res_db, action="DELETE", decision="DENY")

        from dashboard.models import TeamProject
        self.project = TeamProject.objects.create(name="DevOps Migration", manager=self.manager)
        self.project.members.add(self.employee)
        self.project.resources.add(self.res_doc)

    def test_4_1_employee_dashboard_view(self):
        """4.1 Dashboard: assigned projects, available resources, pending requests, trust score, notifications."""
        from monitoring.models import SecurityAlert, AccessLog
        from dashboard.models import AccessRequest

        SecurityAlert.objects.create(
            user=self.employee,
            resource=self.res_db,
            alert_type="Unauthorized access",
            message="Denied OPEN request on Customer Vault",
            risk_score=80.0
        )
        AccessRequest.objects.create(
            user=self.employee,
            cloud_environment=self.azure_env,
            resource=self.res_db,
            action="OPEN",
            business_reason="Q4 Audit",
            status="Pending"
        )
        AccessLog.objects.create(
            user=self.employee,
            resource=self.res_doc,
            action="OPEN",
            decision="ALLOW",
            reason="Policy ALLOW"
        )

        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")
        response = self.client.get(reverse("employee_dashboard"))
        self.assertEqual(response.status_code, 200)

        ctx = response.context
        self.assertIn("assigned_projects", ctx)
        self.assertIn(self.project, ctx["assigned_projects"])
        self.assertEqual(ctx["pending_requests_count"], 1)
        self.assertEqual(ctx["trust_score"], 100)
        self.assertEqual(len(ctx["security_notifications"]), 1)
        self.assertEqual(ctx["my_allow"], 1)

    def test_4_2_cloud_resources_browser_and_filtering(self):
        """4.2 View Cloud Resources: browse AWS/Azure/GCP, classify Accessible, Read-Only, Restricted."""
        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")

        # All resources
        resp = self.client.get(reverse("employee_resources"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["total_resources"], 2)

        # Provider filter
        resp_aws = self.client.get(reverse("employee_resources") + "?provider=AWS")
        self.assertEqual(resp_aws.status_code, 200)
        names = [item["resource"].resource_name for item in resp_aws.context["resources_list"]]
        self.assertIn("Dev Specs", names)
        self.assertNotIn("Customer Vault", names)

        # Tier filter
        resp_accessible = self.client.get(reverse("employee_resources") + "?tier=Accessible")
        self.assertEqual(resp_accessible.status_code, 200)
        for item in resp_accessible.context["resources_list"]:
            self.assertEqual(item["tier"], "Accessible")

    def test_4_3_access_resources_pdp_evaluation(self):
        """4.3 Access Resources: Request action, evaluate against PDP, allow or deny."""
        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")

        # Authorized OPEN on Dev Specs
        resp_allow = self.client.post(reverse("employee_access_check"), {
            "resource_id": self.res_doc.id,
            "action": "OPEN"
        })
        self.assertEqual(resp_allow.status_code, 200)
        data_allow = resp_allow.json()
        self.assertEqual(data_allow["decision"], "ALLOW")
        self.assertTrue(data_allow["is_allowed"])

        # Unauthorized OPEN on Customer Vault
        resp_deny = self.client.post(reverse("employee_access_check"), {
            "resource_id": self.res_db.id,
            "action": "OPEN"
        })
        self.assertEqual(resp_deny.status_code, 200)
        data_deny = resp_deny.json()
        self.assertEqual(data_deny["decision"], "DENY")
        self.assertFalse(data_deny["is_allowed"])
        self.assertTrue(data_deny["can_request_access"])

    def test_4_4_request_additional_access_workflow(self):
        """4.4 Request Additional Access: select restricted resource, provide reason, track status."""
        from dashboard.models import AccessRequest
        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")

        # Submit new request
        resp = self.client.post(reverse("employee_access_request_create"), {
            "resource_id": self.res_db.id,
            "action": "OPEN",
            "business_reason": "Need temporary access to verify client onboarding schemas."
        })
        self.assertEqual(resp.status_code, 302)

        req = AccessRequest.objects.get(user=self.employee, resource=self.res_db, action="OPEN")
        self.assertEqual(req.status, "Pending")
        self.assertEqual(req.business_reason, "Need temporary access to verify client onboarding schemas.")

        # Tracker view
        resp_tracker = self.client.get(reverse("employee_access_requests"))
        self.assertEqual(resp_tracker.status_code, 200)
        self.assertEqual(resp_tracker.context["pending_count"], 1)

        # Duplicate pending request prevented
        resp_dup = self.client.post(reverse("employee_access_request_create"), {
            "resource_id": self.res_db.id,
            "action": "OPEN",
            "business_reason": "Duplicate attempt."
        })
        self.assertEqual(resp_dup.status_code, 302)
        self.assertEqual(AccessRequest.objects.filter(user=self.employee, resource=self.res_db, action="OPEN").count(), 1)

    def test_4_5_view_access_history(self):
        """4.5 View Access History: personal logs, filter permitted/denied, denial reasons."""
        from monitoring.models import AccessLog
        log_allow = AccessLog.objects.create(
            user=self.employee,
            resource=self.res_doc,
            action="OPEN",
            decision="ALLOW",
            reason="Policy matched: ALLOW"
        )
        log_deny = AccessLog.objects.create(
            user=self.employee,
            resource=self.res_db,
            action="OPEN",
            decision="DENY",
            reason="Policy matched: Employee + Customer Vault + OPEN = DENY"
        )

        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")

        # All logs
        resp_all = self.client.get(reverse("my_access_logs"))
        self.assertEqual(resp_all.status_code, 200)
        self.assertEqual(resp_all.context["total_logs"], 2)
        self.assertEqual(resp_all.context["allow_count"], 1)
        self.assertEqual(resp_all.context["deny_count"], 1)

        # Denied only filter
        resp_deny = self.client.get(reverse("my_access_logs") + "?decision=DENY")
        self.assertEqual(resp_deny.status_code, 200)
        logs = list(resp_deny.context["logs"])
        self.assertIn(log_deny, logs)
        self.assertNotIn(log_allow, logs)

    def test_4_6_security_status_view(self):
        """4.6 Security Status: view personal Trust Score, notifications, and penalties."""
        from monitoring.models import SecurityAlert
        SecurityAlert.objects.create(
            user=self.employee,
            resource=self.res_db,
            alert_type="Unauthorized access",
            message="Denied access to Customer Vault",
            risk_score=75.0
        )

        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")
        resp = self.client.get(reverse("employee_security_status"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["trust_score"], 100)
        self.assertEqual(resp.context["trust_status"], "HEALTHY / TRUSTED")
        self.assertEqual(resp.context["total_alerts"], 1)

    def test_employee_restrictions_enforced(self):
        """Employee Restrictions: Cannot access admin or manager management views."""
        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")

        # Admin user management
        resp_users = self.client.get(reverse("user_management"))
        self.assertEqual(resp_users.status_code, 302)

        # Admin policy management
        resp_policy = self.client.get(reverse("policy_management"))
        self.assertEqual(resp_policy.status_code, 302)

        # Admin cloud environment management
        resp_env = self.client.get(reverse("cloud_environment_list"))
        self.assertEqual(resp_env.status_code, 302)

        # Admin dashboard
        resp_admin = self.client.get(reverse("admin_dashboard"))
        self.assertEqual(resp_admin.status_code, 302)

        # Manager dashboard
        resp_mgr = self.client.get(reverse("manager_dashboard"))
        self.assertEqual(resp_mgr.status_code, 302)

    def test_employee_cannot_restore_personal_trust_score(self):
        """Zero Trust Enforcement: Employees cannot self-restore their personal Trust Score."""
        self.employee.trust_score = 30
        self.employee.save()

        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")
        resp = self.client.post(reverse("employee_trust_reset"))
        self.assertEqual(resp.status_code, 302)
        self.employee.refresh_from_db()
        # Trust score must remain depleted
        self.assertEqual(self.employee.trust_score, 30)

    def test_admin_can_restore_user_trust_score(self):
        """Only an Administrator can restore a user's Trust Score."""
        self.employee.trust_score = 25
        self.employee.save()

        # Non-admin cannot call admin reset
        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")
        resp_emp = self.client.post(reverse("admin_user_trust_reset", args=[self.employee.id]))
        self.assertEqual(resp_emp.status_code, 302)
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.trust_score, 25)

        # Admin can successfully restore
        self.client.login(username="admin_sec@technova.com", password="AdminPassword123!")
        resp_admin = self.client.post(reverse("admin_user_trust_reset", args=[self.employee.id]))
        self.assertEqual(resp_admin.status_code, 302)
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.trust_score, 100)

    def test_admin_suspicious_employee_popup_notification(self):
        """Administrator receives popup notification 'The employee is suspicious' when an employee is suspicious."""
        # Non-admin cannot check
        self.client.login(username="employee_test@technova.com", password="EmployeePassword123!")
        resp_emp = self.client.get(reverse("check_suspicious_employee"))
        self.assertEqual(resp_emp.status_code, 200)
        self.assertFalse(resp_emp.json()["is_suspicious"])

        # Create suspicious alert for employee
        from monitoring.models import SecurityAlert
        alert = SecurityAlert.objects.create(
            user=self.employee,
            resource=None,
            alert_type="ML Suspicious Session Anomaly",
            message="Suspicious session activity detected",
            risk_score=75.0,
            attack_probability=0.75
        )

        # Admin logs in and checks
        self.client.login(username="admin_sec@technova.com", password="AdminPassword123!")
        resp_admin = self.client.get(reverse("check_suspicious_employee"))
        self.assertEqual(resp_admin.status_code, 200)
        data = resp_admin.json()
        self.assertTrue(data["is_suspicious"])
        self.assertEqual(data["message"], "The employee is suspicious")

        # Admin dismisses popup
        resp_dismiss = self.client.post(reverse("dismiss_suspicious_alert"), {"alert_id": alert.id})
        self.assertEqual(resp_dismiss.status_code, 200)
        self.assertEqual(resp_dismiss.json()["status"], "ok")

        # Re-check returns False
        resp_recheck = self.client.get(reverse("check_suspicious_employee"))
        self.assertFalse(resp_recheck.json()["is_suspicious"])



