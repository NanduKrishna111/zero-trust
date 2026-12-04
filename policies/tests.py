from django.test import TestCase, Client, override_settings
from django.contrib.auth import get_user_model
from django.urls import reverse
from resources.models import CloudResource, CloudEnvironment
from policies.models import AccessPolicy
from monitoring.models import AccessLog, SecurityAlert
from policies.policy_engine import evaluate_resource_access
from policies.actions import (
    ACTION_OPEN,
    ACTION_DOWNLOAD,
    ACTION_UPDATE,
    ACTION_DELETE,
    ALL_ACTIONS,
    normalize_action,
    get_action_label,
)

User = get_user_model()


class ZeroTrustResourceAccessTestCase(TestCase):
    def setUp(self):
        self.client = Client()

        # Create Users for Roles
        self.employee = User.objects.create_user(
            email="emp@example.com",
            password="password123",
            role="EMPLOYEE"
        )
        self.manager = User.objects.create_user(
            email="mgr@example.com",
            password="password123",
            role="HR"  # HR maps to Manager role
        )
        self.admin = User.objects.create_superuser(
            email="admin_user@example.com",
            password="password123"
        )

        # Create Cloud Resources
        self.project_portal = CloudResource.objects.create(
            resource_name="Project Portal",
            resource_type="Application",
            resource_path="/simulated_cloud/applications/project_portal",
            sensitivity="Medium"
        )
        self.customer_db = CloudResource.objects.create(
            resource_name="Customer Database",
            resource_type="Database",
            resource_path="/simulated_cloud/databases/customer_database",
            sensitivity="Critical"
        )
        self.project_db = CloudResource.objects.create(
            resource_name="Project Database",
            resource_type="Database",
            resource_path="/simulated_cloud/databases/project_database",
            sensitivity="High"
        )
        self.financial_reports = CloudResource.objects.create(
            resource_name="Financial Reports",
            resource_type="Report",
            resource_path="/simulated_cloud/reports/financial_reports",
            sensitivity="Critical"
        )

        # Create Access Policies using canonical actions
        AccessPolicy.objects.create(role="Employee", resource=self.project_portal, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.project_portal, action=ACTION_UPDATE, decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.customer_db, action=ACTION_OPEN, decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.financial_reports, action=ACTION_OPEN, decision="DENY")

        AccessPolicy.objects.create(role="Manager", resource=self.project_db, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.customer_db, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.customer_db, action=ACTION_DELETE, decision="DENY")

        AccessPolicy.objects.create(role="Administrator", resource=self.customer_db, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Administrator", resource=self.customer_db, action=ACTION_DELETE, decision="ALLOW")

    def test_case_1_employee_project_portal_read(self):
        """TEST 1: Employee + Project Portal + OPEN (and legacy READ) -> Expected: ALLOW"""
        context = {"time": 12, "device": "laptop-01", "ip": "192.168.1.10"}
        # Canonical OPEN evaluation
        decision, reason, risk = evaluate_resource_access(self.employee, self.project_portal, ACTION_OPEN, context)
        self.assertEqual(decision, "ALLOW")
        self.assertTrue(AccessLog.objects.filter(user=self.employee, resource=self.project_portal, action=ACTION_OPEN, decision="ALLOW").exists())

        # Legacy READ evaluation maps to OPEN and produces canonical log
        dec_legacy, _, _ = evaluate_resource_access(self.employee, self.project_portal, "READ", context)
        self.assertEqual(dec_legacy, "ALLOW")
        self.assertTrue(AccessLog.objects.filter(user=self.employee, resource=self.project_portal, action=ACTION_OPEN).exists())

    def test_case_2_employee_customer_db_read(self):
        """TEST 2: Employee + Customer Database + OPEN -> Expected: DENY"""
        context = {"time": 12, "device": "laptop-01", "ip": "192.168.1.10"}
        decision, reason, risk = evaluate_resource_access(self.employee, self.customer_db, ACTION_OPEN, context)
        self.assertEqual(decision, "DENY")
        self.assertTrue(AccessLog.objects.filter(user=self.employee, resource=self.customer_db, action=ACTION_OPEN, decision="DENY").exists())
        self.assertTrue(SecurityAlert.objects.filter(user=self.employee, resource=self.customer_db).exists())

    def test_case_3_employee_financial_reports_read(self):
        """TEST 3: Employee + Financial Reports + OPEN -> Expected: DENY"""
        context = {"time": 12, "device": "laptop-01", "ip": "192.168.1.10"}
        decision, reason, risk = evaluate_resource_access(self.employee, self.financial_reports, ACTION_OPEN, context)
        self.assertEqual(decision, "DENY")
        self.assertTrue(AccessLog.objects.filter(user=self.employee, resource=self.financial_reports, action=ACTION_OPEN, decision="DENY").exists())

    def test_case_4_manager_project_db_read(self):
        """TEST 4: Manager + Project Database + OPEN -> Expected: ALLOW"""
        context = {"time": 12, "device": "laptop-02", "ip": "192.168.1.20"}
        decision, reason, risk = evaluate_resource_access(self.manager, self.project_db, ACTION_OPEN, context)
        self.assertEqual(decision, "ALLOW")
        self.assertTrue(AccessLog.objects.filter(user=self.manager, resource=self.project_db, action=ACTION_OPEN, decision="ALLOW").exists())

    def test_case_5_manager_customer_db_delete(self):
        """TEST 5: Manager + Customer Database + DELETE -> Expected: DENY"""
        context = {"time": 12, "device": "laptop-02", "ip": "192.168.1.20"}
        decision, reason, risk = evaluate_resource_access(self.manager, self.customer_db, "DELETE", context)
        self.assertEqual(decision, "DENY")
        self.assertTrue(AccessLog.objects.filter(user=self.manager, resource=self.customer_db, action="DELETE", decision="DENY").exists())

    def test_case_6_admin_customer_db_delete(self):
        """TEST 6: Administrator + Customer Database + DELETE -> Expected: ALLOW"""
        context = {"time": 12, "device": "admin-laptop", "ip": "192.168.1.1"}
        decision, reason, risk = evaluate_resource_access(self.admin, self.customer_db, "DELETE", context)
        self.assertEqual(decision, "ALLOW")
        self.assertTrue(AccessLog.objects.filter(user=self.admin, resource=self.customer_db, action="DELETE", decision="ALLOW").exists())

    def test_case_7_unknown_role_resource_action(self):
        """TEST 7: Unknown role / resource / action combination -> Expected: DENY"""
        context = {"time": 12, "device": "unknown-dev", "ip": "10.0.0.99"}
        decision, reason, risk = evaluate_resource_access(self.employee, self.customer_db, "DELETE", context)
        self.assertEqual(decision, "DENY")
        self.assertTrue(AccessLog.objects.filter(user=self.employee, resource=self.customer_db, action="DELETE", decision="DENY").exists())

    def test_case_8_risk_score_80_threshold_not_blocked(self):
        """Risk score 80: threshold alone does not block; policy allows."""
        self.employee.trust_score = 20  # base risk = 80
        self.employee.save()
        context = {"time": 12, "device": "laptop-01", "ip": "192.168.1.10"}
        decision, reason, risk = evaluate_resource_access(self.employee, self.project_portal, ACTION_OPEN, context)
        self.assertEqual(risk, 80)
        self.assertEqual(decision, "ALLOW")

    def test_case_9_risk_score_81_blocked(self):
        """Risk score 81 or higher: access must be blocked even if policy allows."""
        self.employee.trust_score = 19  # base risk = 81
        self.employee.save()
        context = {"time": 12, "device": "laptop-01", "ip": "192.168.1.10"}
        decision, reason, risk = evaluate_resource_access(self.employee, self.project_portal, ACTION_OPEN, context)
        self.assertGreater(risk, 80)
        self.assertEqual(decision, "DENY")
        self.assertTrue(AccessLog.objects.filter(user=self.employee, resource=self.project_portal, decision="DENY", risk_score__gt=80).exists())
        self.assertTrue(SecurityAlert.objects.filter(user=self.employee, resource=self.project_portal, alert_type="High Risk Anomaly").exists())

    def test_case_10_direct_api_endpoint_high_risk_blocked(self):
        """Direct API call to /resource/<id>/access/ must be blocked when risk > 80."""
        self.employee.trust_score = 10  # base risk = 90
        self.employee.save()
        self.client.login(username="emp@example.com", password="password123")

        response = self.client.get(f"/resource/{self.project_portal.id}/access/?action=READ")
        self.assertEqual(response.status_code, 403)
        data = response.json()
        self.assertEqual(data["status"], "DENY")
        self.assertGreater(data["risk_score"], 80)

    def test_case_11_direct_api_endpoint_low_risk_allowed(self):
        """Direct API call to /resource/<id>/access/ allowed for healthy user with valid policy."""
        self.employee.trust_score = 100
        self.employee.save()
        self.client.login(username="emp@example.com", password="password123")

        response = self.client.get(f"/resource/{self.project_portal.id}/access/?action=READ")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "ALLOW")


class PolicyManagementCompleteModuleTests(TestCase):
    """
    Complete Zero Trust Policy Management Module Test Suite.
    Directly satisfies requirements 1 through 15 specified in user requirements.
    """
    def setUp(self):
        self.client = Client()

        # Users
        self.employee = User.objects.create_user(
            email="emp_module@zt.test",
            password="Password123!",
            role="EMPLOYEE",
            status="Active"
        )
        self.manager = User.objects.create_user(
            email="mgr_module@zt.test",
            password="Password123!",
            role="Manager",
            status="Active"
        )
        self.admin = User.objects.create_superuser(
            email="admin_module@zt.test",
            password="Password123!"
        )

        # Cloud Environments
        self.env_aws = CloudEnvironment.objects.create(
            name="AWS East Test", provider="AWS", status="Active"
        )
        self.env_azure = CloudEnvironment.objects.create(
            name="Azure Central Test", provider="Azure", status="Active"
        )
        self.env_gcp = CloudEnvironment.objects.create(
            name="GCP West Test", provider="GCP", status="Active"
        )

        # Cloud Resources
        self.handbook = CloudResource.objects.create(
            resource_name="Employee Handbook",
            resource_type="Storage",
            sensitivity="Medium",
            cloud_environment=self.env_aws,
            resource_path="/simulated_clouds/aws/handbook.pdf",
            status="Active"
        )
        self.sales_records = CloudResource.objects.create(
            resource_name="Sales Records",
            resource_type="Storage",
            sensitivity="High",
            cloud_environment=self.env_azure,
            resource_path="/simulated_clouds/azure/sales.csv",
            status="Active"
        )
        self.project_notes = CloudResource.objects.create(
            resource_name="Project Notes",
            resource_type="Document",
            sensitivity="Medium",
            cloud_environment=self.env_gcp,
            resource_path="/simulated_clouds/gcp/notes.txt",
            description="Initial project notes content",
            status="Active"
        )

        # Demonstration Policies
        # Employee Handbook
        AccessPolicy.objects.create(role="Employee", resource=self.handbook, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.handbook, action=ACTION_DOWNLOAD, decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.handbook, action=ACTION_UPDATE, decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.handbook, action=ACTION_DELETE, decision="DENY")
        AccessPolicy.objects.create(role="Manager", resource=self.handbook, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.handbook, action=ACTION_DOWNLOAD, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.handbook, action=ACTION_UPDATE, decision="DENY")
        AccessPolicy.objects.create(role="Manager", resource=self.handbook, action=ACTION_DELETE, decision="DENY")

        # Sales Records
        AccessPolicy.objects.create(role="Employee", resource=self.sales_records, action=ACTION_OPEN, decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.sales_records, action=ACTION_DOWNLOAD, decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.sales_records, action=ACTION_UPDATE, decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.sales_records, action=ACTION_DELETE, decision="DENY")
        AccessPolicy.objects.create(role="Manager", resource=self.sales_records, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.sales_records, action=ACTION_DOWNLOAD, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.sales_records, action=ACTION_UPDATE, decision="DENY")
        AccessPolicy.objects.create(role="Manager", resource=self.sales_records, action=ACTION_DELETE, decision="DENY")

        # Project Notes
        AccessPolicy.objects.create(role="Employee", resource=self.project_notes, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.project_notes, action=ACTION_DOWNLOAD, decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.project_notes, action=ACTION_UPDATE, decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.project_notes, action=ACTION_DELETE, decision="DENY")
        AccessPolicy.objects.create(role="Manager", resource=self.project_notes, action=ACTION_OPEN, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.project_notes, action=ACTION_DOWNLOAD, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.project_notes, action=ACTION_UPDATE, decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.project_notes, action=ACTION_DELETE, decision="DENY")

    def test_01_employee_can_read_employee_handbook_when_permitted(self):
        """1. Employee can read Employee Handbook when permitted."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        decision, reason, risk = evaluate_resource_access(self.employee, self.handbook, ACTION_OPEN, context)
        self.assertEqual(decision, "ALLOW")

        self.client.login(username="emp_module@zt.test", password="Password123!")
        response = self.client.get(f"/resource/{self.handbook.id}/view/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["decision"], "ALLOW")

    def test_02_employee_can_download_employee_handbook_when_permitted(self):
        """2. Employee can download Employee Handbook when permitted."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        decision, reason, risk = evaluate_resource_access(self.employee, self.handbook, ACTION_DOWNLOAD, context)
        self.assertEqual(decision, "ALLOW")

        self.client.login(username="emp_module@zt.test", password="Password123!")
        response = self.client.get(f"/resource/{self.handbook.id}/download/")
        self.assertEqual(response.status_code, 200)

    def test_03_employee_cannot_write_or_delete_employee_handbook_when_denied(self):
        """3. Employee cannot update/write or delete Employee Handbook when denied."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        decision_w, _, _ = evaluate_resource_access(self.employee, self.handbook, ACTION_UPDATE, context)
        self.assertEqual(decision_w, "DENY")
        decision_d, _, _ = evaluate_resource_access(self.employee, self.handbook, ACTION_DELETE, context)
        self.assertEqual(decision_d, "DENY")

        self.client.login(username="emp_module@zt.test", password="Password123!")
        resp_update = self.client.post(f"/resource/{self.handbook.id}/update/", {"description": "tampered"})
        self.assertEqual(resp_update.status_code, 403)
        self.assertEqual(resp_update.json()["decision"], "DENY")

        resp_del = self.client.post(f"/resource/{self.handbook.id}/delete/")
        self.assertEqual(resp_del.status_code, 403)
        self.assertEqual(resp_del.json()["decision"], "DENY")

    def test_04_employee_cannot_read_or_download_sales_records_when_denied(self):
        """4. Employee cannot open or download Sales Records when denied."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        decision_r, _, _ = evaluate_resource_access(self.employee, self.sales_records, ACTION_OPEN, context)
        self.assertEqual(decision_r, "DENY")
        decision_dl, _, _ = evaluate_resource_access(self.employee, self.sales_records, ACTION_DOWNLOAD, context)
        self.assertEqual(decision_dl, "DENY")

        self.client.login(username="emp_module@zt.test", password="Password123!")
        resp_view = self.client.get(f"/resource/{self.sales_records.id}/view/")
        self.assertEqual(resp_view.status_code, 403)

        resp_dl = self.client.get(f"/resource/{self.sales_records.id}/download/")
        self.assertEqual(resp_dl.status_code, 403)

    def test_05_manager_can_read_and_download_sales_records_when_permitted(self):
        """5. Manager can open and download Sales Records when permitted."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        decision_r, _, _ = evaluate_resource_access(self.manager, self.sales_records, ACTION_OPEN, context)
        self.assertEqual(decision_r, "ALLOW")
        decision_dl, _, _ = evaluate_resource_access(self.manager, self.sales_records, ACTION_DOWNLOAD, context)
        self.assertEqual(decision_dl, "ALLOW")

        self.client.login(username="mgr_module@zt.test", password="Password123!")
        resp_view = self.client.get(f"/resource/{self.sales_records.id}/view/")
        self.assertEqual(resp_view.status_code, 200)

        resp_dl = self.client.get(f"/resource/{self.sales_records.id}/download/")
        self.assertEqual(resp_dl.status_code, 200)

    def test_06_manager_can_update_project_notes_when_permitted(self):
        """6. Manager can update Project Notes when permitted."""
        self.client.login(username="mgr_module@zt.test", password="Password123!")
        response = self.client.post(f"/resource/{self.project_notes.id}/update/", {
            "description": "Updated sprint notes by manager"
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["decision"], "ALLOW")
        self.project_notes.refresh_from_db()
        self.assertEqual(self.project_notes.description, "Updated sprint notes by manager")

    def test_07_manager_cannot_delete_project_notes_when_denied(self):
        """7. Manager cannot delete Project Notes when denied."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        decision, reason, _ = evaluate_resource_access(self.manager, self.project_notes, ACTION_DELETE, context)
        self.assertEqual(decision, "DENY")

        self.client.login(username="mgr_module@zt.test", password="Password123!")
        response = self.client.post(f"/resource/{self.project_notes.id}/delete/")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["decision"], "DENY")
        self.assertTrue(CloudResource.objects.filter(id=self.project_notes.id).exists())

    def test_08_missing_policies_result_in_denial(self):
        """8. Missing policies result in denial (Default Deny)."""
        unconfigured = CloudResource.objects.create(
            resource_name="Unconfigured Asset",
            resource_type="Storage",
            sensitivity="High",
            cloud_environment=self.env_aws,
            status="Active"
        )
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        dec_emp, reason_emp, _ = evaluate_resource_access(self.employee, unconfigured, ACTION_OPEN, context)
        self.assertEqual(dec_emp, "DENY")
        self.assertIn("Default Deny", reason_emp)

        dec_mgr, reason_mgr, _ = evaluate_resource_access(self.manager, unconfigured, ACTION_DOWNLOAD, context)
        self.assertEqual(dec_mgr, "DENY")
        self.assertIn("Default Deny", reason_mgr)

    def test_09_changing_policy_persists_after_page_refresh(self):
        """9. Changing a policy persists after page refresh."""
        self.client.login(username="admin_module@zt.test", password="Password123!")
        # Toggle Employee on Handbook for UPDATE from DENY to ALLOW
        toggle_resp = self.client.post(reverse("policy_toggle"), {
            "role": "Employee",
            "resource_id": self.handbook.id,
            "action": "UPDATE",
            "decision": "ALLOW"
        })
        self.assertEqual(toggle_resp.status_code, 200)
        self.assertEqual(toggle_resp.json()["status"], "success")

        # Simulate page refresh by requesting policy_management page
        page_resp = self.client.get(reverse("policy_management"))
        self.assertEqual(page_resp.status_code, 200)

        # Verify persisted state in MySQL database
        persisted = AccessPolicy.objects.get(
            role="Employee", resource=self.handbook, action=ACTION_UPDATE
        )
        self.assertEqual(persisted.decision, "ALLOW")

    def test_10_unauthorized_users_cannot_modify_policies(self):
        """10. Unauthorized users cannot modify policies."""
        self.client.login(username="emp_module@zt.test", password="Password123!")
        # Attempt toggle
        resp1 = self.client.post(reverse("policy_toggle"), {
            "role": "Employee",
            "resource_id": self.handbook.id,
            "action": "DELETE",
            "decision": "ALLOW"
        })
        # Must be redirected or forbidden, never allowed to modify policy
        self.assertNotEqual(resp1.status_code, 200)
        policy = AccessPolicy.objects.get(role="Employee", resource=self.handbook, action="DELETE")
        self.assertEqual(policy.decision, "DENY")

        self.client.login(username="mgr_module@zt.test", password="Password123!")
        resp2 = self.client.post(reverse("policy_create"), {
            "role": "Manager",
            "resource_id": self.handbook.id,
            "action": "DELETE",
            "decision": "ALLOW"
        })
        self.assertNotEqual(resp2.status_code, 200)
        policy_mgr = AccessPolicy.objects.get(role="Manager", resource=self.handbook, action="DELETE")
        self.assertEqual(policy_mgr.decision, "DENY")

    def test_11_direct_api_requests_cannot_bypass_authorization(self):
        """11. Direct API requests cannot bypass authorization."""
        # Unauthenticated request
        self.client.logout()
        resp_unauth = self.client.get(f"/resource/{self.handbook.id}/access/?action=READ")
        self.assertIn(resp_unauth.status_code, [302, 401, 403])

        # Authenticated user without permission
        self.client.login(username="emp_module@zt.test", password="Password123!")
        resp_api = self.client.get(f"/resource/{self.sales_records.id}/access/?action=READ")
        self.assertEqual(resp_api.status_code, 403)
        self.assertEqual(resp_api.json()["decision"], "DENY")

        # High risk score user is blocked even on permitted resource
        self.employee.trust_score = 15  # risk > 80
        self.employee.save()
        resp_risk = self.client.get(f"/resource/{self.handbook.id}/access/?action=READ")
        self.assertEqual(resp_risk.status_code, 403)
        self.assertEqual(resp_risk.json()["decision"], "DENY")
        self.assertGreater(resp_risk.json()["risk_score"], 80)

    def test_12_direct_file_urls_cannot_bypass_download_permission(self):
        """12. Direct file URLs cannot bypass DOWNLOAD permission."""
        self.client.login(username="emp_module@zt.test", password="Password123!")
        # Attempt direct download of sales records
        resp = self.client.get(f"/resource/{self.sales_records.id}/download/")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["decision"], "DENY")

    def test_13_inactive_resources_and_inactive_cloud_environments_cannot_be_accessed(self):
        """13. Inactive resources and inactive cloud environments cannot be accessed."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}

        # Inactive resource
        self.handbook.status = "Inactive"
        self.handbook.save()
        dec_res, reason_res, _ = evaluate_resource_access(self.employee, self.handbook, ACTION_OPEN, context)
        self.assertEqual(dec_res, "DENY")
        self.assertIn("inactive", reason_res.lower())

        # Inactive cloud environment
        self.handbook.status = "Active"
        self.handbook.save()
        self.env_aws.status = "Inactive"
        self.env_aws.save()
        dec_env, reason_env, _ = evaluate_resource_access(self.employee, self.handbook, ACTION_OPEN, context)
        self.assertEqual(dec_env, "DENY")
        self.assertIn("inactive", reason_env.lower())

    def test_14_existing_risk_engine_and_rbac_tests_continue_to_pass(self):
        """14. Existing risk-engine and RBAC rules function accurately."""
        # Initial trust score
        initial_trust = self.employee.trust_score
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        # Denied request applies trust penalty
        evaluate_resource_access(self.employee, self.sales_records, ACTION_OPEN, context)
        self.employee.refresh_from_db()
        self.assertLess(self.employee.trust_score, initial_trust)

    def test_15_access_decisions_are_recorded_through_existing_logging_system(self):
        """15. Access decisions are recorded through the existing logging system."""
        context = {"time": 10, "device": "laptop", "ip": "10.0.0.1"}
        # Allowed operation
        evaluate_resource_access(self.employee, self.handbook, ACTION_OPEN, context)
        self.assertTrue(
            AccessLog.objects.filter(
                user=self.employee, resource=self.handbook, action=ACTION_OPEN, decision="ALLOW"
            ).exists()
        )

        # Denied operation logs AccessLog and SecurityAlert
        evaluate_resource_access(self.employee, self.sales_records, ACTION_DELETE, context)
        self.assertTrue(
            AccessLog.objects.filter(
                user=self.employee, resource=self.sales_records, action=ACTION_DELETE, decision="DENY"
            ).exists()
        )
        self.assertTrue(
            SecurityAlert.objects.filter(
                user=self.employee, resource=self.sales_records, alert_type="Unauthorized access"
            ).exists()
        )


class EmployeePermissionsMatrixResourceListSyncTestCase(TestCase):
    """
    Test asserting that permissions matrix and employee resource list agree
    for the same user and resource (specifically verifying resource 'base' with WRITE/UPDATE).
    Also asserts:
    - Canonical mapping of WRITE to UPDATE.
    - Status labeling ('Policy allows, blocked by risk') when trust score is depleted.
    - PDP rules remain intact (ML & Trust score deny at access time).
    """
    def setUp(self):
        self.client = Client()
        self.employee = User.objects.create_user(
            email="emp_sync@zt.test",
            password="Password123!",
            role="EMPLOYEE",
            trust_score=100,
            last_risk_score=0.0
        )
        self.admin = User.objects.create_superuser(
            email="admin_sync@zt.test",
            password="Password123!"
        )
        self.env = CloudEnvironment.objects.create(
            name="AWS Production", provider="AWS", status="Active"
        )
        # Resource "base" matching user issue description
        self.base_res = CloudResource.objects.create(
            resource_name="base",
            resource_type="Database",
            cloud_environment=self.env,
            status="Active",
            sensitivity="Medium"
        )
        # AccessPolicy matching exact DB state: role=Employee, resource=base, action="UPDATE", decision="ALLOW"
        AccessPolicy.objects.create(
            role="Employee",
            resource=self.base_res,
            action="UPDATE",
            decision="ALLOW"
        )

    def test_matrix_and_resource_list_agree_for_base_resource(self):
        """Matrix view and employee resource list view must derive identical permissions for 'base'."""
        from policies.policy_engine import (
            get_resource_permissions_map,
            get_role_resource_action_decision,
            get_resource_access_tier,
        )

        # 1. Check helper functions directly
        perm_map = get_resource_permissions_map("Employee", self.base_res)
        self.assertEqual(perm_map["UPDATE"], "ALLOW")
        self.assertEqual(get_role_resource_action_decision("Employee", self.base_res, "UPDATE"), "ALLOW")
        self.assertEqual(get_role_resource_action_decision("Employee", self.base_res, "WRITE"), "ALLOW")

        # 2. Check matrix view (as admin)
        self.client.login(username="admin_sync@zt.test", password="Password123!")
        matrix_resp = self.client.get(reverse("policy_management"))
        self.assertEqual(matrix_resp.status_code, 200)
        import json
        matrix_perms = json.loads(matrix_resp.context["matrix_permissions_json"])
        self.assertEqual(matrix_perms.get(f"Employee_{self.base_res.id}_UPDATE"), "ALLOW")

        # 3. Check employee resource list view (as employee)
        self.client.login(username="emp_sync@zt.test", password="Password123!")
        res_list_resp = self.client.get(reverse("employee_resources"))
        self.assertEqual(res_list_resp.status_code, 200)

        # Locate base in context
        base_item = None
        for item in res_list_resp.context["resources_list"]:
            if item["resource"].id == self.base_res.id:
                base_item = item
                break

        self.assertIsNotNone(base_item, "Resource 'base' must appear in resources_list")
        self.assertIn("UPDATE", base_item["allowed_actions"])
        self.assertEqual(base_item["tier"], "Accessible")
        self.assertEqual(base_item["status_label"], "ACCESSIBLE")
        self.assertEqual(base_item["badge_class"], "badge-allow")
        self.assertTrue(base_item["is_allowed"])

        # 4. Check HTML response contains enabled Update button
        content = res_list_resp.content.decode("utf-8")
        self.assertIn("ACCESSIBLE", content)
        self.assertIn(f"evaluateAccess('{self.base_res.id}', 'UPDATE')", content)

        # 5. Live PDP evaluation allows UPDATE for healthy user
        context = {"time": 12, "device": "trusted-laptop", "ip": "192.168.1.50"}
        dec, reason, risk = evaluate_resource_access(self.employee, self.base_res, "UPDATE", context)
        self.assertEqual(dec, "ALLOW")
        self.assertIn("ALLOW", reason)

    def test_pdp_risk_gating_and_ui_label_when_trust_score_depleted(self):
        """Trust Score depletion still blocks PDP at access time, but UI labels the reason instead of bare RESTRICTED."""
        from policies.policy_engine import evaluate_resource_access

        # Deplete employee trust score
        self.employee.trust_score = 0
        self.employee.save()

        # 1. Live PDP evaluation denies access at runtime due to trust score
        context = {"time": 12, "device": "trusted-laptop", "ip": "192.168.1.50"}
        dec, reason, risk = evaluate_resource_access(self.employee, self.base_res, "UPDATE", context)
        self.assertEqual(dec, "DENY")
        self.assertIn("Trust score depleted", reason)

        # 2. Check employee resources view reflects risk blocking with exact label
        self.client.login(username="emp_sync@zt.test", password="Password123!")
        resp = self.client.get(reverse("employee_resources"))
        self.assertEqual(resp.status_code, 200)

        base_item = next(
            item for item in resp.context["resources_list"]
            if item["resource"].id == self.base_res.id
        )
        self.assertEqual(base_item["tier"], "Restricted")
        self.assertEqual(base_item["status_label"], "RESTRICTED")
        self.assertEqual(base_item["reason_label"], "Policy allows, blocked by risk")
        self.assertTrue(base_item["is_risk_blocked"])

        # Check rendered HTML contains the label
        content = resp.content.decode("utf-8")
        self.assertIn("Policy allows, blocked by risk", content)

    def test_policy_toggle_synchronizes_update_and_write(self):
        """Toggling permission via policy_toggle synchronizes canonical UPDATE and alias WRITE."""
        self.client.login(username="admin_sync@zt.test", password="Password123!")

        # Toggle to DENY
        resp = self.client.post(reverse("policy_toggle"), {
            "role": "Employee",
            "resource_id": self.base_res.id,
            "action": "UPDATE",
            "decision": "DENY"
        })
        self.assertEqual(resp.status_code, 200)

        # Verify both canonical and alias checks agree it's now DENY
        from policies.policy_engine import get_resource_permissions_map
        pmap = get_resource_permissions_map("Employee", self.base_res)
        self.assertEqual(pmap["UPDATE"], "DENY")

        # Toggle back using 'WRITE' as input action
        resp2 = self.client.post(reverse("policy_toggle"), {
            "role": "Employee",
            "resource_id": self.base_res.id,
            "action": "WRITE",
            "decision": "ALLOW"
        })
        self.assertEqual(resp2.status_code, 200)
        pmap2 = get_resource_permissions_map("Employee", self.base_res)
        self.assertEqual(pmap2["UPDATE"], "ALLOW")


class StandardizedActionsCanonicalTestCase(TestCase):
    """
    Validates:
    1. Single source of truth in policies/actions.py (normalize_action, display labels, choices).
    2. RBAC DENY preservation (DENY wins on collisions and cannot be bypassed).
    3. ML threshold override (ML >= 0.50 blocks policy ALLOW with exact reason:
       'Policy allows Open, blocked by ML anomaly (0.62 >= 0.50)', but never grants access).
    4. Matrix and resource list synchronization via shared helper get_allowed_resource_actions.
    """

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            email="zt_user@standardized.test",
            password="Password123!",
            role="EMPLOYEE",
            trust_score=100,
            last_risk_score=0.0
        )
        self.env = CloudEnvironment.objects.create(name="AWS Test Env", provider="AWS", status="Active")
        self.resource = CloudResource.objects.create(
            resource_name="Secure Financial Ledger",
            resource_type="Database",
            cloud_environment=self.env,
            status="Active",
            sensitivity="Critical"
        )

    def test_normalize_action_all_legacy_aliases(self):
        """All legacy names map to exactly four canonical actions, case-insensitively."""
        # OPEN mappings
        self.assertEqual(normalize_action("OPEN"), ACTION_OPEN)
        self.assertEqual(normalize_action("open"), ACTION_OPEN)
        self.assertEqual(normalize_action("READ"), ACTION_OPEN)
        self.assertEqual(normalize_action("read"), ACTION_OPEN)
        self.assertEqual(normalize_action("VIEW"), ACTION_OPEN)
        self.assertEqual(normalize_action("view"), ACTION_OPEN)

        # DOWNLOAD mappings
        self.assertEqual(normalize_action("DOWNLOAD"), ACTION_DOWNLOAD)
        self.assertEqual(normalize_action("download"), ACTION_DOWNLOAD)

        # UPDATE mappings
        self.assertEqual(normalize_action("UPDATE"), ACTION_UPDATE)
        self.assertEqual(normalize_action("update"), ACTION_UPDATE)
        self.assertEqual(normalize_action("WRITE"), ACTION_UPDATE)
        self.assertEqual(normalize_action("write"), ACTION_UPDATE)
        self.assertEqual(normalize_action("RIGHT"), ACTION_UPDATE)
        self.assertEqual(normalize_action("right"), ACTION_UPDATE)
        self.assertEqual(normalize_action("EDIT"), ACTION_UPDATE)
        self.assertEqual(normalize_action("edit"), ACTION_UPDATE)
        self.assertEqual(normalize_action("MODIFY"), ACTION_UPDATE)
        self.assertEqual(normalize_action("modify"), ACTION_UPDATE)

        # DELETE mappings
        self.assertEqual(normalize_action("DELETE"), ACTION_DELETE)
        self.assertEqual(normalize_action("delete"), ACTION_DELETE)
        self.assertEqual(normalize_action("REMOVE"), ACTION_DELETE)
        self.assertEqual(normalize_action("remove"), ACTION_DELETE)

        # Unknown action raises ValueError
        with self.assertRaises(ValueError):
            normalize_action("INVALID_ACTION_NAME")

    def test_get_action_label_display_strings(self):
        """get_action_label returns the user-facing display label for each canonical action."""
        self.assertEqual(get_action_label(ACTION_OPEN), "Open")
        self.assertEqual(get_action_label(ACTION_DOWNLOAD), "Download")
        self.assertEqual(get_action_label(ACTION_UPDATE), "Update")
        self.assertEqual(get_action_label(ACTION_DELETE), "Delete")
        # Legacy name passed to label returns canonical label
        self.assertEqual(get_action_label("READ"), "Open")
        self.assertEqual(get_action_label("WRITE"), "Update")

    @override_settings(ENABLE_ML_ACCESS_BLOCK=True)
    def test_ml_anomaly_blocks_allowed_policy_with_exact_reason(self):
        """When ENABLE_ML_ACCESS_BLOCK is True and policy allows Open, ML threat probability >= 0.50 overrides ALLOW to DENY."""
        AccessPolicy.objects.create(
            role="Employee",
            resource=self.resource,
            action=ACTION_OPEN,
            decision="ALLOW"
        )

        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "10.10.10.1",
            "ml_result": {
                "is_available": True,
                "label": "SUSPICIOUS",
                "is_suspicious": True,
                "p_attack": 0.62,
                "threshold": 0.50,
            }
        }

        decision, reason, risk = evaluate_resource_access(self.user, self.resource, ACTION_OPEN, context)
        self.assertEqual(decision, "DENY")
        self.assertEqual(reason, "ML Anomaly Detected: Policy allows Open, blocked by ML anomaly (0.62 >= 0.50)")
        self.assertNotEqual(reason, "RESTRICTED")

        # Verify access log records canonical action and exact reason
        log = AccessLog.objects.filter(user=self.user, resource=self.resource).order_by("-created_at").first()
        self.assertIsNotNone(log)
        self.assertEqual(log.action, ACTION_OPEN)
        self.assertEqual(log.decision, "DENY")
        self.assertEqual(log.reason, "ML Anomaly Detected: Policy allows Open, blocked by ML anomaly (0.62 >= 0.50)")

    def test_ml_anomaly_does_not_block_allowed_policy_by_default(self):
        """When ENABLE_ML_ACCESS_BLOCK is False (default), ML anomaly does not override ALLOW to DENY."""
        AccessPolicy.objects.create(
            role="Employee",
            resource=self.resource,
            action=ACTION_OPEN,
            decision="ALLOW"
        )

        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "10.10.10.1",
            "ml_result": {
                "is_available": True,
                "label": "SUSPICIOUS",
                "is_suspicious": True,
                "p_attack": 0.62,
                "threshold": 0.50,
            }
        }

        decision, reason, risk = evaluate_resource_access(self.user, self.resource, ACTION_OPEN, context)
        self.assertEqual(decision, "ALLOW")
        self.assertIn("ALLOW", reason)

    def test_ml_normal_permits_allowed_policy(self):
        """When policy allows Open and ML prediction is NORMAL (< 0.50), access is granted."""
        AccessPolicy.objects.create(
            role="Employee",
            resource=self.resource,
            action=ACTION_OPEN,
            decision="ALLOW"
        )

        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "10.10.10.1",
            "ml_result": {
                "is_available": True,
                "label": "NORMAL",
                "is_suspicious": False,
                "p_attack": 0.12,
                "threshold": 0.50,
            }
        }

        decision, reason, risk = evaluate_resource_access(self.user, self.resource, ACTION_OPEN, context)
        self.assertEqual(decision, "ALLOW")
        self.assertIn("ALLOW", reason)

    def test_ml_never_overrides_rbac_deny(self):
        """ML prediction of NORMAL must NEVER grant access when RBAC policy is DENY."""
        AccessPolicy.objects.create(
            role="Employee",
            resource=self.resource,
            action=ACTION_OPEN,
            decision="DENY"
        )

        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "10.10.10.1",
            "ml_result": {
                "is_available": True,
                "label": "NORMAL",
                "is_suspicious": False,
                "p_attack": 0.01,
                "threshold": 0.50,
            }
        }

        decision, reason, risk = evaluate_resource_access(self.user, self.resource, ACTION_OPEN, context)
        self.assertEqual(decision, "DENY")
        self.assertIn("DENY", reason)

    def test_collision_resolution_deny_wins(self):
        """
        Verify that collision resolution preserves DENY when ALLOW and DENY collide
        for the same (role, resource, normalized_action).
        """
        import importlib
        migration_mod = importlib.import_module('policies.migrations.0004_standardize_actions_data')
        forwards_standardize_actions = migration_mod.forwards_standardize_actions
        from django.apps import apps

        # Create colliding records: UPDATE (ALLOW) and WRITE (DENY)
        p1 = AccessPolicy.objects.create(role="Employee", resource=self.resource, action="UPDATE", decision="ALLOW")
        p2 = AccessPolicy.objects.create(role="Employee", resource=self.resource, action="WRITE", decision="DENY")

        forwards_standardize_actions(apps, None)

        # After normalization, exactly one record remains with decision DENY
        policies = AccessPolicy.objects.filter(role="Employee", resource=self.resource, action=ACTION_UPDATE)
        self.assertEqual(policies.count(), 1)
        self.assertEqual(policies.first().decision, "DENY")



