from django.urls import path
from . import views

urlpatterns = [
    # Auth
    path("", views.login_view, name="login"),
    path("otp/", views.mfa_view, name="mfa"),
    path("logout/", views.logout_view, name="logout"),

    # Dashboard router
    path("dashboard/", views.dashboard_view, name="dashboard"),

    # Admin dashboard
    path("admin-dashboard/", views.admin_dashboard_view, name="admin_dashboard"),

    # User management
    path("users/", views.user_management_view, name="user_management"),
    path("users/create/", views.user_create_view, name="user_create"),
    path("users/<int:user_id>/edit/", views.user_edit_view, name="user_edit"),
    path("users/<int:user_id>/toggle-status/", views.user_toggle_status_view, name="user_toggle_status"),
    path("users/<int:user_id>/trust-reset/", views.admin_user_trust_reset_view, name="admin_user_trust_reset"),

    # Manager & Employee dashboards
    path("manager/", views.manager_dashboard_view, name="manager_dashboard"),
    path("manager/teams/", views.manager_teams_view, name="manager_teams"),
    path("manager/teams/create/", views.manager_team_create_view, name="manager_team_create"),
    path("manager/teams/<int:project_id>/assign-member/", views.manager_assign_member_view, name="manager_assign_member"),
    path("manager/teams/<int:project_id>/remove-member/<int:user_id>/", views.manager_remove_member_view, name="manager_remove_member"),
    path("manager/teams/<int:project_id>/assign-resource/", views.manager_assign_resource_view, name="manager_assign_resource"),
    path("manager/teams/<int:project_id>/remove-resource/<int:resource_id>/", views.manager_remove_resource_view, name="manager_remove_resource"),
    path("manager/access-requests/", views.manager_access_requests_view, name="manager_access_requests"),
    path("manager/access-requests/create/", views.manager_access_request_create_view, name="manager_access_request_create"),
    path("manager/access-requests/<int:request_id>/approve/", views.manager_access_request_approve_view, name="manager_access_request_approve"),
    path("manager/access-requests/<int:request_id>/reject/", views.manager_access_request_reject_view, name="manager_access_request_reject"),
    path("manager/team-activity/", views.manager_team_activity_view, name="manager_team_activity"),
    path("manager/reports/", views.manager_reports_view, name="manager_reports"),
    path("manager/reports/download-csv/", views.manager_reports_download_view, name="manager_reports_download_csv"),

    # Admin access request approvals
    path("admin-dashboard/access-requests/", views.admin_access_requests_view, name="admin_access_requests"),
    path("admin-dashboard/access-requests/<int:request_id>/approve/", views.admin_access_request_approve_view, name="admin_access_request_approve"),
    path("admin-dashboard/access-requests/<int:request_id>/reject/", views.admin_access_request_reject_view, name="admin_access_request_reject"),

    path("employee/", views.employee_dashboard_view, name="employee_dashboard"),
    path("employee/resources/", views.employee_resources_view, name="employee_resources"),
    path("employee/access-check/", views.employee_access_check_view, name="employee_access_check"),
    path("employee/access-requests/", views.employee_access_requests_view, name="employee_access_requests"),
    path("employee/access-requests/create/", views.employee_access_request_create_view, name="employee_access_request_create"),
    path("employee/security-status/", views.employee_security_status_view, name="employee_security_status"),
    path("employee/trust-reset/", views.employee_trust_reset_view, name="employee_trust_reset"),
    path("access-check/", views.employee_access_check_view, name="access_check"),
    path("api/check-suspicious/", views.check_suspicious_employee_api, name="check_suspicious_employee"),
    path("api/dismiss-suspicious/", views.dismiss_suspicious_alert_api, name="dismiss_suspicious_alert"),
]
