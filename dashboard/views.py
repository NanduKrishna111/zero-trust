import csv
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout, get_user_model
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse
from django.db.models import Avg, Count, Q

from resources.models import CloudResource, CloudEnvironment
from policies.models import AccessPolicy
from monitoring.models import AccessLog, SecurityAlert, AnomalyDetectionResult
from policies.actions import (
    ALL_ACTIONS,
    ACTION_OPEN,
    ACTION_DOWNLOAD,
    ACTION_UPDATE,
    ACTION_DELETE,
    ACTION_DISPLAY_LABELS,
    normalize_action,
    get_action_label,
)
from policies.risk_engine import calculate_risk, apply_trust_penalty
from policies.policy_engine import (
    policy_decision,
    get_resource_permissions_map,
    get_resource_access_tier,
    get_allowed_resource_actions,
    evaluate_resource_access,
)
from .decorators import admin_required, manager_required, get_context
from .models import TeamProject, AccessRequest

User = get_user_model()


# -----------------------------------------------------------------------
# LOGIN / LOGOUT
# -----------------------------------------------------------------------
def login_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard")

    if request.method == "POST":
        identifier = (request.POST.get("email") or request.POST.get("username") or "").strip()
        password = (request.POST.get("password") or "").strip()

        # Resolve email if user entered a username / employee id
        auth_username = identifier
        if "@" not in identifier:
            matched = User.objects.filter(profile__iexact=identifier).first() or \
                      User.objects.filter(phone__iexact=identifier).first() or \
                      User.objects.filter(email__istartswith=f"{identifier}@").first()
            if matched:
                auth_username = matched.email

        # 1. Authenticate user
        user = authenticate(request, username=auth_username, password=password)

        if user is None:
            # Failed login penalty
            existing_user = User.objects.filter(email=auth_username).first()
            if existing_user:
                existing_user.failed_attempts += 1
                apply_trust_penalty(existing_user, 10)
                existing_user.save(update_fields=['failed_attempts'])

                # Log failed attempt
                context = get_context(request)
                AccessLog.objects.create(
                    user=existing_user,
                    resource=None,
                    action="LOGIN",
                    decision="DENY",
                    reason=f"Failed login attempt (Invalid password). Trust Score: {existing_user.trust_score}",
                    device=context["device"],
                    ip_address=context["ip"],
                    location=context["location"],
                    time=context["time"],
                    risk_score=calculate_risk(context=context, user=existing_user, decision="DENY")
                )
                try:
                    from monitoring.log_anomaly_detector import dispatch_async_user_analysis
                    dispatch_async_user_analysis(existing_user, hours=24.0, persist=True)
                except Exception:
                    pass

            messages.error(request, "Invalid username or password")
            return redirect("login")

        # Check if user is active / blocked
        if not user.is_active or user.is_blocked:
            messages.error(request, "Your account has been deactivated. Please contact the administrator.")
            return redirect("login")

        # Reset failed attempts on success
        if user.failed_attempts > 0:
            user.failed_attempts = 0
            user.save(update_fields=['failed_attempts'])

        # 2. Collect context
        context = get_context(request)

        # 3. Risk score calculation
        final_risk = calculate_risk(
            time=context["time"],
            location=context["location"],
            device=context["device"],
            ip=context["ip"],
            user=user,
            decision="ALLOW",
            is_login=True
        )

        # 4. Policy decision
        decision = policy_decision(final_risk)

        # 5. Store access log (login event, no resource)
        AccessLog.objects.create(
            user=user,
            resource=None,
            action="LOGIN",
            decision=decision,
            reason=f"Login attempt. Risk score: {final_risk}",
            device=context["device"],
            ip_address=context["ip"],
            location=context["location"],
            time=context["time"],
            risk_score=final_risk
        )

        # 6. Enforce decision
        if decision == "BLOCK":
            from django.utils import timezone
            import datetime
            recent_alert = SecurityAlert.objects.filter(
                user=user,
                alert_type="High Risk Login Blocked",
                created_at__gte=timezone.now() - datetime.timedelta(seconds=60)
            ).first()
            if not recent_alert:
                SecurityAlert.objects.create(
                    user=user,
                    resource=None,
                    alert_type="High Risk Login Blocked",
                    message=f"Login blocked for {user.email} due to high risk score {final_risk}",
                    risk_score=final_risk,
                    ip_address=context["ip"]
                )
            try:
                from monitoring.log_anomaly_detector import dispatch_async_user_analysis
                dispatch_async_user_analysis(user, hours=24.0, persist=True)
            except Exception:
                pass
            messages.error(request, "🚫 Access Blocked due to high risk score.")
            return redirect("login")

        # ALLOW
        login(request, user)
        import time
        request.session['session_start_time'] = time.time()
        return redirect("dashboard")

    return render(request, "login.html")


def logout_view(request):
    logout(request)
    messages.info(request, "Session terminated successfully.")
    return redirect("login")


def mfa_view(request):
    """Kept for URL compatibility — redirects to login."""
    return redirect("login")


# -----------------------------------------------------------------------
# DASHBOARD ROUTER — sends each role to its own dashboard
# -----------------------------------------------------------------------
@login_required(login_url="login")
def dashboard_view(request):
    role = request.user.normalized_role
    if role == "Administrator":
        return redirect("admin_dashboard")
    elif role == "Manager":
        return redirect("manager_dashboard")
    else:
        return redirect("employee_dashboard")


# -----------------------------------------------------------------------
# ADMINISTRATOR VIEWS
# -----------------------------------------------------------------------
@admin_required
def admin_dashboard_view(request):
    admin_filter = Q(role__in=['Administrator', 'Admin', 'ADMIN', 'ADMINISTRATOR']) | Q(is_superuser=True) | Q(is_staff=True)
    admin_res_filter = Q(user__role__in=['Administrator', 'Admin', 'ADMIN', 'ADMINISTRATOR']) | Q(user__is_superuser=True) | Q(user__is_staff=True)
    admin_uids = set(User.objects.filter(admin_filter).values_list("id", flat=True))

    # Auto-sync anomaly detection if newer access logs exist for non-admin users
    needs_sync = False
    latest_log = AccessLog.objects.exclude(user_id__in=admin_uids).order_by("-created_at").first()
    latest_result = AnomalyDetectionResult.objects.exclude(admin_res_filter).order_by("-created_at").first()
    if latest_log:
        if not latest_result or latest_log.created_at > latest_result.created_at:
            needs_sync = True
        else:
            for uid in AccessLog.objects.exclude(user_id__in=admin_uids).order_by("-created_at").values_list("user_id", flat=True).distinct()[:10]:
                if uid:
                    u_log = AccessLog.objects.filter(user_id=uid).order_by("-created_at").first()
                    u_res = AnomalyDetectionResult.objects.filter(user_id=uid).order_by("-created_at").first()
                    if u_log and (not u_res or u_log.created_at > u_res.created_at):
                        needs_sync = True
                        break

    if needs_sync:
        try:
            from monitoring.log_anomaly_detector import dispatch_async_behavioral_threat_detection
            dispatch_async_behavioral_threat_detection(hours=24.0, persist=True)
        except Exception:
            pass

    total_users = User.objects.count()
    active_users = User.objects.filter(is_active=True, is_blocked=False).count()
    total_resources = CloudResource.objects.count()
    total_requests = AccessLog.objects.count()
    allow_count = AccessLog.objects.filter(decision="ALLOW").count()
    deny_count = AccessLog.objects.filter(decision="DENY").count()
    alert_count = SecurityAlert.objects.count()
    anomaly_count = AnomalyDetectionResult.objects.exclude(admin_res_filter).filter(is_suspicious=True).count()
    high_risk_count = (
        AccessLog.objects.filter(risk_score__gte=50).count()
        + SecurityAlert.objects.filter(risk_score__gte=50).count()
    )

    recent_logs = AccessLog.objects.select_related("user", "resource").order_by("-created_at")[:10]
    recent_alerts = SecurityAlert.objects.select_related("user", "resource").order_by("-created_at")[:5]

    # Show latest distinct evaluation per non-admin user on admin dashboard
    seen_uids = set()
    distinct_anomalies = []
    for r in AnomalyDetectionResult.objects.select_related("user").exclude(admin_res_filter).order_by("-updated_at", "-created_at"):
        if r.user_id not in seen_uids:
            seen_uids.add(r.user_id)
            distinct_anomalies.append(r)
            if len(distinct_anomalies) >= 5:
                break
    recent_anomalies = distinct_anomalies
    users = User.objects.all().order_by("-date_joined")[:10]

    return render(request, "admin_dashboard.html", {
        "total_users": total_users,
        "active_users": active_users,
        "total_resources": total_resources,
        "total_requests": total_requests,
        "allow_count": allow_count,
        "deny_count": deny_count,
        "alert_count": alert_count,
        "anomaly_count": anomaly_count,
        "high_risk_count": high_risk_count,
        "recent_logs": recent_logs,
        "recent_alerts": recent_alerts,
        "recent_anomalies": recent_anomalies,
        "users": users,
    })


@admin_required
def user_management_view(request):
    users = User.objects.all().order_by("id")
    return render(request, "user_management.html", {"users": users})


@admin_required
def user_create_view(request):
    if request.method == "POST":
        fullname = request.POST.get("fullname", "").strip()
        employee_id = request.POST.get("employee_id", "").strip()
        email = request.POST.get("email", "").strip()
        username_field = request.POST.get("username", "").strip()
        password = request.POST.get("password", "").strip()
        role = request.POST.get("role", "Employee").strip()
        status = request.POST.get("status", "Active").strip()

        if not email or not password:
            messages.error(request, "Email and password are required.")
        elif User.objects.filter(email=email).exists():
            messages.error(request, f"User {email} already exists.")
        else:
            is_active = (status.lower() == "active")
            is_blocked = not is_active
            is_superuser = (role == "Administrator")
            is_staff = is_superuser

            db_role = "Administrator" if role == "Administrator" else ("Manager" if role == "Manager" else "EMPLOYEE")

            new_u = User.objects.create_user(
                email=email,
                password=password,
                fullname=fullname or None,
                phone=employee_id or None,
                profile=username_field or (email.split('@')[0] if '@' in email else email),
                role=db_role,
                status=status,
                is_active=is_active,
                is_blocked=is_blocked,
                is_superuser=is_superuser,
                is_staff=is_staff,
            )
            try:
                from monitoring.log_anomaly_detector import dispatch_async_user_analysis
                dispatch_async_user_analysis(new_u, hours=24.0, persist=True)
            except Exception:
                pass
            messages.success(request, f"User '{fullname or email}' created successfully with role '{role}'.")
    return redirect("user_management")


@admin_required
def user_edit_view(request, user_id):
    target_user = get_object_or_404(User, id=user_id)

    if request.method == "POST":
        email = request.POST.get("email", "").strip()
        fullname = request.POST.get("fullname", "").strip()
        employee_id = request.POST.get("employee_id", "").strip()
        username_field = request.POST.get("username", "").strip()
        role = request.POST.get("role", target_user.role).strip()
        password = request.POST.get("password", "").strip()
        status = request.POST.get("status", "Active").strip()
        is_blocked = (status.lower() != "active")

        target_user.email = email or target_user.email
        target_user.fullname = fullname or None
        target_user.phone = employee_id or target_user.phone
        target_user.profile = username_field or target_user.profile
        target_user.status = status
        target_user.is_blocked = is_blocked
        target_user.is_active = not is_blocked

        if role in ["Administrator", "Admin", "ADMIN"]:
            target_user.role = "Administrator"
            target_user.is_superuser = True
            target_user.is_staff = True
        elif role in ["Manager", "HR", "TEAM_LEAD"]:
            target_user.role = "Manager"
            target_user.is_superuser = False
            target_user.is_staff = False
        else:
            target_user.role = "EMPLOYEE"
            target_user.is_superuser = False
            target_user.is_staff = False

        trust_score_input = request.POST.get("trust_score")
        if trust_score_input is not None and trust_score_input != "":
            try:
                new_trust = max(0, min(100, int(trust_score_input)))
                target_user.trust_score = new_trust
                if new_trust == 100:
                    target_user.last_risk_score = 0.0
                    target_user.failed_attempts = 0
            except ValueError:
                pass

        if password:
            target_user.set_password(password)

        target_user.save()
        try:
            from monitoring.log_anomaly_detector import dispatch_async_user_analysis
            dispatch_async_user_analysis(target_user, hours=24.0, persist=True)
        except Exception:
            pass
        messages.success(request, f"User {target_user.email} updated successfully.")
        return redirect("user_management")

    user_logs = AccessLog.objects.filter(user=target_user).order_by("-created_at")[:20]
    return render(request, "user_edit.html", {
        "target_user": target_user,
        "user_logs": user_logs,
    })


@admin_required
def user_toggle_status_view(request, user_id):
    if request.method == "POST":
        target_user = get_object_or_404(User, id=user_id)
        target_user.is_blocked = not target_user.is_blocked
        target_user.is_active = not target_user.is_blocked
        target_user.save()
        status = "blocked" if target_user.is_blocked else "activated"
        messages.success(request, f"User {target_user.email} has been {status}.")
    return redirect("user_management")


# -----------------------------------------------------------------------
# MANAGER VIEWS
# -----------------------------------------------------------------------
@manager_required
def manager_dashboard_view(request):
    role = request.user.normalized_role
    all_resources = CloudResource.objects.select_related('cloud_environment').all().order_by("id")
    role_policies = AccessPolicy.objects.filter(role__iexact=role).order_by('id')
    policies_by_resource = {}
    for p in role_policies:
        policies_by_resource.setdefault(p.resource_id, []).append(p)

    resources_status = []
    for r in all_resources:
        res_policies = policies_by_resource.get(r.id, [])
        allowed_actions = get_allowed_resource_actions(role, r, preloaded_policies=res_policies)
        is_allowed = len(allowed_actions) > 0
        if ACTION_OPEN in allowed_actions:
            action = ACTION_OPEN
        elif allowed_actions:
            action = allowed_actions[0]
        else:
            action = ACTION_OPEN

        if is_allowed:
            status_label = f"ALLOWED ({', '.join(allowed_actions)})" if (len(allowed_actions) < 4 and allowed_actions != [ACTION_OPEN]) else "ALLOWED"
        else:
            status_label = "DENIED / BLOCKED"

        resources_status.append({
            "resource": r,
            "is_allowed": is_allowed,
            "action": action,
            "allowed_actions": allowed_actions,
            "status_label": status_label,
            "decision": "ALLOW" if is_allowed else "DENY",
        })

    # Real managed projects and assigned team members
    managed_projects = TeamProject.objects.filter(manager=request.user).prefetch_related('members', 'resources')
    team_members = User.objects.filter(assigned_projects__manager=request.user).distinct()

    employees = User.objects.filter(
        is_superuser=False
    ).exclude(
        role__in=["Administrator", "Admin", "HR", "TEAM_LEAD", "Manager"]
    ).order_by("id")

    my_projects = []
    for rs in resources_status:
        if rs["is_allowed"]:
            my_projects.append({
                "resource": rs["resource"],
                "action": rs["action"],
                "allowed_actions": rs["allowed_actions"],
            })

    # Employee / Team Access Requests (Manager Request Area)
    team_requests_qs = AccessRequest.objects.filter(
        Q(user__assigned_projects__manager=request.user) | Q(user__role__in=['EMPLOYEE', 'Employee', 'employee'])
    ).exclude(user=request.user).distinct().select_related(
        'user', 'cloud_environment', 'resource', 'reviewer'
    ).order_by("-created_at")

    team_requests = team_requests_qs[:6]
    pending_team_requests_count = team_requests_qs.filter(status="Pending").count()

    my_requests = AccessRequest.objects.filter(user=request.user).select_related(
        'cloud_environment', 'resource'
    ).order_by("-created_at")[:5]
    pending_my_requests_count = AccessRequest.objects.filter(user=request.user, status="Pending").count()
    pending_requests_count = pending_team_requests_count + pending_my_requests_count

    my_logs = AccessLog.objects.filter(user=request.user).select_related("resource").order_by("-created_at")[:10]
    my_allow = AccessLog.objects.filter(user=request.user, decision="ALLOW").count()
    my_deny = AccessLog.objects.filter(user=request.user, decision="DENY").count()
    assigned_resources_count = sum(1 for rs in resources_status if rs["is_allowed"])

    return render(request, "manager_dashboard.html", {
        "resources_status": resources_status,
        "my_projects": my_projects,
        "managed_projects": managed_projects,
        "team_members": team_members,
        "employees": employees,
        "team_requests": team_requests,
        "pending_team_requests_count": pending_team_requests_count,
        "my_requests": my_requests,
        "pending_requests_count": pending_requests_count,
        "my_logs": my_logs,
        "my_allow": my_allow,
        "my_deny": my_deny,
        "total_team": team_members.count() if team_members.exists() else employees.count(),
        "assigned_resources_count": assigned_resources_count,
        "projects_count": managed_projects.count(),
    })


@manager_required
def manager_teams_view(request):
    managed_projects = TeamProject.objects.filter(manager=request.user).prefetch_related('members', 'resources')
    available_employees = User.objects.filter(is_active=True, is_blocked=False).exclude(role__in=["Administrator", "Admin"]).order_by("id")
    available_resources = CloudResource.objects.filter(status="Active").select_related("cloud_environment").order_by("id")
    
    return render(request, "manager_teams.html", {
        "projects": managed_projects,
        "available_employees": available_employees,
        "available_resources": available_resources,
    })


@manager_required
def manager_team_create_view(request):
    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        description = request.POST.get("description", "").strip()
        if not name:
            messages.error(request, "Project/Team name is required.")
        elif TeamProject.objects.filter(manager=request.user, name=name).exists():
            messages.error(request, f"You already have a project/team named '{name}'.")
        else:
            TeamProject.objects.create(
                name=name,
                description=description,
                manager=request.user,
                status="Active"
            )
            messages.success(request, f"Team project '{name}' created successfully.")
    return redirect("manager_teams")


@manager_required
def manager_assign_member_view(request, project_id):
    if request.method == "POST":
        project = get_object_or_404(TeamProject, id=project_id, manager=request.user)
        user_id = request.POST.get("member_id")
        if not user_id:
            messages.error(request, "Please select an employee.")
            return redirect("manager_teams")
        
        member = get_object_or_404(User, id=user_id, is_active=True, is_blocked=False)
        if member.role in ["Administrator", "Admin"]:
            messages.error(request, "Administrators cannot be assigned as team members.")
            return redirect("manager_teams")
            
        if project.members.filter(id=member.id).exists():
            messages.warning(request, f"Employee '{member.fullname or member.email}' is already assigned to this project.")
        else:
            project.members.add(member)
            messages.success(request, f"Employee '{member.fullname or member.email}' assigned to project '{project.name}'.")
    return redirect("manager_teams")


@manager_required
def manager_remove_member_view(request, project_id, user_id):
    if request.method == "POST":
        project = get_object_or_404(TeamProject, id=project_id, manager=request.user)
        member = get_object_or_404(User, id=user_id)
        if project.members.filter(id=member.id).exists():
            project.members.remove(member)
            messages.success(request, f"Employee '{member.fullname or member.email}' removed from project '{project.name}'.")
        else:
            messages.error(request, "Member is not in this project.")
    return redirect("manager_teams")


@manager_required
def manager_assign_resource_view(request, project_id):
    if request.method == "POST":
        project = get_object_or_404(TeamProject, id=project_id, manager=request.user)
        resource_id = request.POST.get("resource_id")
        if not resource_id:
            messages.error(request, "Please select a resource.")
            return redirect("manager_teams")
            
        resource = get_object_or_404(CloudResource, id=resource_id)
        if project.resources.filter(id=resource.id).exists():
            messages.warning(request, f"Resource '{resource.resource_name}' is already assigned to this project.")
        else:
            project.resources.add(resource)
            messages.success(request, f"Resource '{resource.resource_name}' assigned to project '{project.name}'.")
    return redirect("manager_teams")


@manager_required
def manager_remove_resource_view(request, project_id, resource_id):
    if request.method == "POST":
        project = get_object_or_404(TeamProject, id=project_id, manager=request.user)
        resource = get_object_or_404(CloudResource, id=resource_id)
        if project.resources.filter(id=resource.id).exists():
            project.resources.remove(resource)
            messages.success(request, f"Resource '{resource.resource_name}' removed from project '{project.name}'.")
        else:
            messages.error(request, "Resource is not assigned to this project.")
    return redirect("manager_teams")


@manager_required
def manager_access_requests_view(request):
    from django.db.models import Q
    team_member_ids = list(User.objects.filter(assigned_projects__manager=request.user).values_list("id", flat=True).distinct())

    # Employee / Team requests (all requests submitted by employees or team members, excluding manager's own)
    employee_requests_qs = AccessRequest.objects.filter(
        Q(user_id__in=team_member_ids) | Q(user__role__in=['EMPLOYEE', 'Employee', 'employee'])
    ).exclude(user=request.user).distinct().select_related(
        'user', 'cloud_environment', 'resource', 'reviewer'
    ).order_by("-created_at")

    status_filter = request.GET.get("status", "").strip()
    if status_filter in ["Pending", "Approved", "Rejected"]:
        employee_requests = employee_requests_qs.filter(status=status_filter)
    else:
        employee_requests = employee_requests_qs

    total_employee_requests = employee_requests_qs.count()
    pending_employee_count = employee_requests_qs.filter(status="Pending").count()
    approved_employee_count = employee_requests_qs.filter(status="Approved").count()
    rejected_employee_count = employee_requests_qs.filter(status="Rejected").count()

    # Manager's own requests submitted for themselves
    my_requests = AccessRequest.objects.filter(user=request.user).select_related(
        'cloud_environment', 'resource', 'reviewer'
    ).order_by("-created_at")
    
    environments = CloudEnvironment.objects.filter(status="Active")
    resources = CloudResource.objects.filter(status="Active").select_related("cloud_environment")
    
    return render(request, "manager_access_requests.html", {
        "employee_requests": employee_requests,
        "selected_status": status_filter,
        "total_employee_requests": total_employee_requests,
        "pending_employee_count": pending_employee_count,
        "approved_employee_count": approved_employee_count,
        "rejected_employee_count": rejected_employee_count,
        "pending_team_requests_count": pending_employee_count,
        "my_requests": my_requests,
        "environments": environments,
        "resources": resources,
    })


@manager_required
def manager_access_request_approve_view(request, request_id):
    if request.method == "POST":
        req = get_object_or_404(AccessRequest, id=request_id)
        if req.user_id == request.user.id:
            messages.error(request, "Managers cannot approve their own access requests. Administrator review is required.")
            return redirect("manager_access_requests")

        notes = request.POST.get("reviewer_notes", "").strip() or "Approved by Manager"

        # Update or create policy granting access for Employee role
        from policies.models import AccessPolicy
        AccessPolicy.objects.update_or_create(
            role="Employee",
            resource=req.resource,
            action=req.action,
            defaults={"decision": "ALLOW"}
        )

        # If employee belongs to manager's project, attach resource to project as well
        for project in TeamProject.objects.filter(manager=request.user, members=req.user):
            project.resources.add(req.resource)

        req.status = "Approved"
        req.reviewer = request.user
        req.reviewer_notes = notes
        req.save()

        messages.success(request, f"✓ Approved access request #{req.id} for {req.user.email} on '{req.resource.resource_name}' [{req.action}]. Zero Trust policy updated to ALLOW.")
    return redirect("manager_access_requests")


@manager_required
def manager_access_request_reject_view(request, request_id):
    if request.method == "POST":
        req = get_object_or_404(AccessRequest, id=request_id)
        notes = request.POST.get("reviewer_notes", "").strip() or "Rejected by Manager"

        req.status = "Rejected"
        req.reviewer = request.user
        req.reviewer_notes = notes
        req.save()

        messages.warning(request, f"Access request #{req.id} for {req.user.email} on '{req.resource.resource_name}' has been rejected.")
    return redirect("manager_access_requests")


@manager_required
def manager_access_request_create_view(request):
    if request.method == "POST":
        resource_id = request.POST.get("resource_id")
        raw_action = request.POST.get("action", ACTION_OPEN)
        action = normalize_action(raw_action)
        business_reason = request.POST.get("business_reason", "").strip()

        if not resource_id or not business_reason:
            messages.error(request, "Resource and business justification reason are required.")
            return redirect("manager_access_requests")

        resource = get_object_or_404(CloudResource, id=resource_id)
        if action not in ALL_ACTIONS:
            messages.error(request, "Invalid action requested.")
            return redirect("manager_access_requests")

        # Check existing pending request
        pending_exists = AccessRequest.objects.filter(
            user=request.user,
            resource=resource,
            action=action,
            status="Pending"
        ).exists()
        if pending_exists:
            messages.warning(request, f"A pending request for {resource.resource_name} [{action}] already exists.")
            return redirect("manager_access_requests")

        AccessRequest.objects.create(
            user=request.user,
            cloud_environment=resource.cloud_environment,
            resource=resource,
            action=action,
            business_reason=business_reason,
            status="Pending"
        )
        messages.success(request, f"Access request for '{resource.resource_name}' [{action}] submitted. Pending Administrator approval.")
    return redirect("manager_access_requests")


@admin_required
def admin_access_requests_view(request):
    requests_list = AccessRequest.objects.all().select_related(
        'user', 'resource', 'cloud_environment', 'reviewer'
    ).order_by("-created_at")
    pending_count = AccessRequest.objects.filter(status="Pending").count()
    approved_count = AccessRequest.objects.filter(status="Approved").count()
    rejected_count = AccessRequest.objects.filter(status="Rejected").count()

    return render(request, "admin_access_requests.html", {
        "requests_list": requests_list,
        "pending_count": pending_count,
        "approved_count": approved_count,
        "rejected_count": rejected_count,
    })


@admin_required
def admin_access_request_approve_view(request, request_id):
    if request.method == "POST":
        req = get_object_or_404(AccessRequest, id=request_id)
        notes = request.POST.get("reviewer_notes", "").strip()

        # Update or create policy granting access
        role = req.user.normalized_role
        AccessPolicy.objects.update_or_create(
            role=role,
            resource=req.resource,
            action=req.action,
            defaults={"decision": "ALLOW"}
        )

        req.status = "Approved"
        req.reviewer = request.user
        req.reviewer_notes = notes
        req.save()

        messages.success(request, f"Access request #{req.id} for {req.user.email} approved. Zero Trust policy updated to ALLOW.")
    return redirect("admin_access_requests")


@admin_required
def admin_access_request_reject_view(request, request_id):
    if request.method == "POST":
        req = get_object_or_404(AccessRequest, id=request_id)
        notes = request.POST.get("reviewer_notes", "").strip()

        req.status = "Rejected"
        req.reviewer = request.user
        req.reviewer_notes = notes
        req.save()

        messages.warning(request, f"Access request #{req.id} for {req.user.email} has been rejected.")
    return redirect("admin_access_requests")


@manager_required
def manager_team_activity_view(request):
    # Scoped to members of projects managed by request.user, plus manager's own project actions
    team_member_ids = list(User.objects.filter(
        assigned_projects__manager=request.user
    ).values_list("id", flat=True).distinct())

    if request.user.id not in team_member_ids:
        team_member_ids.append(request.user.id)

    team_members = User.objects.filter(id__in=team_member_ids).order_by("fullname", "email")

    # Scoped logs
    logs_qs = AccessLog.objects.filter(user_id__in=team_member_ids).select_related("user", "resource")
    alerts_qs = SecurityAlert.objects.filter(user_id__in=team_member_ids).select_related("user", "resource")

    # Filters
    selected_member_id = request.GET.get("member_id", "").strip()
    selected_action = request.GET.get("action", "").strip()
    selected_decision = request.GET.get("decision", "").strip()

    if selected_member_id:
        try:
            m_id = int(selected_member_id)
            if m_id in team_member_ids:
                logs_qs = logs_qs.filter(user_id=m_id)
                alerts_qs = alerts_qs.filter(user_id=m_id)
        except ValueError:
            pass

    if selected_action:
        logs_qs = logs_qs.filter(action__iexact=selected_action)

    if selected_decision:
        logs_qs = logs_qs.filter(decision__iexact=selected_decision)

    logs = logs_qs.order_by("-created_at")[:100]
    alerts = alerts_qs.order_by("-created_at")[:50]

    return render(request, "manager_team_activity.html", {
        "logs": logs,
        "alerts": alerts,
        "team_members": team_members,
        "selected_member_id": selected_member_id,
        "selected_action": selected_action,
        "selected_decision": selected_decision,
        "total_team_logs": logs_qs.count(),
        "total_team_alerts": alerts_qs.count(),
    })


@manager_required
def manager_reports_view(request):
    team_member_ids = list(User.objects.filter(
        assigned_projects__manager=request.user
    ).values_list("id", flat=True).distinct())

    if request.user.id not in team_member_ids:
        team_member_ids.append(request.user.id)

    team_members = User.objects.filter(id__in=team_member_ids).order_by("fullname", "email")

    total_logs = AccessLog.objects.filter(user_id__in=team_member_ids).count()
    allow_count = AccessLog.objects.filter(user_id__in=team_member_ids, decision="ALLOW").count()
    deny_count = AccessLog.objects.filter(user_id__in=team_member_ids, decision="DENY").count()
    allow_ratio = round((allow_count / total_logs * 100), 1) if total_logs > 0 else 0
    deny_ratio = round((deny_count / total_logs * 100), 1) if total_logs > 0 else 0
    alerts_count = SecurityAlert.objects.filter(user_id__in=team_member_ids).count()

    avg_risk_data = AccessLog.objects.filter(user_id__in=team_member_ids).aggregate(Avg("risk_score"))
    avg_risk = round(avg_risk_data["risk_score__avg"] or 0, 1)

    # Top resources accessed by team
    top_resources = AccessLog.objects.filter(
        user_id__in=team_member_ids,
        resource__isnull=False
    ).values("resource__resource_name").annotate(
        total=Count("id")
    ).order_by("-total")[:5]

    # Per-member summary
    member_stats = []
    for m in team_members:
        m_logs = AccessLog.objects.filter(user=m)
        m_total = m_logs.count()
        m_allow = m_logs.filter(decision="ALLOW").count()
        m_deny = m_logs.filter(decision="DENY").count()
        member_stats.append({
            "user": m,
            "total": m_total,
            "allow": m_allow,
            "deny": m_deny,
            "trust_score": m.trust_score,
        })

    return render(request, "manager_reports.html", {
        "team_members": team_members,
        "member_stats": member_stats,
        "total_logs": total_logs,
        "allow_count": allow_count,
        "deny_count": deny_count,
        "allow_ratio": allow_ratio,
        "deny_ratio": deny_ratio,
        "alerts_count": alerts_count,
        "avg_risk": avg_risk,
        "top_resources": top_resources,
    })


@manager_required
def manager_reports_download_view(request):
    team_member_ids = list(User.objects.filter(
        assigned_projects__manager=request.user
    ).values_list("id", flat=True).distinct())

    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="manager_team_activity_report.csv"'

    writer = csv.writer(response)
    writer.writerow([
        "Timestamp",
        "Employee Name",
        "Email",
        "Resource",
        "Cloud Provider",
        "Action",
        "Decision",
        "Risk Score",
        "Device",
        "IP Address",
        "Reason"
    ])

    logs = AccessLog.objects.filter(
        user_id__in=team_member_ids
    ).select_related("user", "resource", "resource__cloud_environment").order_by("-created_at")[:1000]

    for log in logs:
        provider = log.resource.cloud_environment.provider if (log.resource and log.resource.cloud_environment) else "N/A"
        writer.writerow([
            log.created_at.strftime("%Y-%m-%d %H:%M:%S") if log.created_at else "",
            log.user.fullname or log.user.profile or log.user.email if log.user else "Unknown",
            log.user.email if log.user else "",
            log.resource.resource_name if log.resource else "System",
            provider,
            log.action,
            log.decision,
            log.risk_score,
            log.device or "",
            log.ip_address or "",
            log.reason or ""
        ])

    return response


# -----------------------------------------------------------------------
# EMPLOYEE VIEWS
# -----------------------------------------------------------------------
@login_required(login_url="login")
def employee_dashboard_view(request):
    """
    Employee Portal Dashboard (Requirement 4.1):
    - View assigned projects and available resources across simulated clouds
    - View pending and recent access requests
    - Monitor personal Trust Score and recent activity
    - View relevant security notifications
    """
    from policies.policy_engine import (
        get_resource_permissions_map,
        get_resource_access_tier,
    )
    role = request.user.normalized_role
    all_resources = list(CloudResource.objects.select_related('cloud_environment').all().order_by("cloud_environment__provider", "id"))
    role_policies = AccessPolicy.objects.filter(role__iexact=role).order_by('id')
    policies_by_resource = {}
    for p in role_policies:
        policies_by_resource.setdefault(p.resource_id, []).append(p)

    trust_score = getattr(request.user, "trust_score", 100)
    last_risk = getattr(request.user, "last_risk_score", 0.0)
    is_blocked = getattr(request.user, "is_blocked", False)
    is_risk_blocked = bool(is_blocked or trust_score <= 20 or last_risk > 80)

    resources_status = []
    accessible_count = 0
    readonly_count = 0
    restricted_count = 0

    for r in all_resources:
        res_policies = policies_by_resource.get(r.id, [])
        allowed_actions = get_allowed_resource_actions(role, r, preloaded_policies=res_policies)
        is_allowed = len(allowed_actions) > 0

        tier, badge_class, status_label, reason_label = get_resource_access_tier(
            allowed_actions=allowed_actions,
            is_risk_blocked=is_risk_blocked
        )

        if tier == "Accessible":
            accessible_count += 1
        elif tier in ("Open-Only", "Read-Only"):
            readonly_count += 1
        else:
            restricted_count += 1

        resources_status.append({
            "resource": r,
            "is_allowed": is_allowed,
            "tier": tier,
            "badge_class": badge_class,
            "allowed_actions": allowed_actions,
            "status_label": status_label,
            "reason_label": reason_label,
            "is_risk_blocked": is_risk_blocked,
            "decision": "ALLOW" if is_allowed else "DENY",
        })

    # Assigned Projects (TeamProject where employee is member)
    assigned_projects = TeamProject.objects.filter(
        members=request.user,
        status="Active"
    ).prefetch_related('resources', 'resources__cloud_environment', 'manager').order_by("-created_at")

    # Fallback/Direct allowed resources
    my_projects = []
    for rs in resources_status:
        if rs["is_allowed"]:
            my_projects.append({
                "resource": rs["resource"],
                "allowed_actions": rs["allowed_actions"],
                "tier": rs["tier"],
            })

    # Pending & Recent Access Requests
    my_requests = AccessRequest.objects.filter(user=request.user).select_related(
        'cloud_environment', 'resource', 'reviewer'
    ).order_by("-created_at")[:5]
    pending_requests_count = AccessRequest.objects.filter(user=request.user, status="Pending").count()

    # Security Notifications for this Employee
    security_notifications = SecurityAlert.objects.filter(user=request.user).select_related(
        'resource'
    ).order_by("-created_at")[:5]

    # Activity & Trust Stats
    my_logs = AccessLog.objects.filter(user=request.user).select_related("resource", "resource__cloud_environment").order_by("-created_at")[:10]
    my_allow = AccessLog.objects.filter(user=request.user, decision="ALLOW").count()
    my_deny = AccessLog.objects.filter(user=request.user, decision="DENY").count()

    trust_score = getattr(request.user, "trust_score", 100)
    if trust_score >= 80:
        trust_status = "HEALTHY / TRUSTED"
        trust_badge = "badge-allow"
        trust_color = "var(--success)"
    elif trust_score >= 50:
        trust_status = "ELEVATED RISK"
        trust_badge = "badge-warn"
        trust_color = "var(--warn)"
    else:
        trust_status = "CRITICAL / RESTRICTED"
        trust_badge = "badge-deny"
        trust_color = "var(--danger)"

    return render(request, "employee_dashboard.html", {
        "resources_status": resources_status[:8],
        "all_resources_count": len(resources_status),
        "assigned_projects": assigned_projects,
        "my_projects": my_projects,
        "my_requests": my_requests,
        "pending_requests_count": pending_requests_count,
        "security_notifications": security_notifications,
        "my_logs": my_logs,
        "my_allow": my_allow,
        "my_deny": my_deny,
        "accessible_count": accessible_count,
        "readonly_count": readonly_count,
        "restricted_count": restricted_count,
        "trust_score": trust_score,
        "trust_status": trust_status,
        "trust_badge": trust_badge,
        "trust_color": trust_color,
    })


@login_required(login_url="login")
def employee_resources_view(request):
    """
    Cloud Resources Explorer (Requirement 4.2 & 4.3):
    - Browse resources across AWS, Azure, and GCP simulations.
    - Identify resources marked as accessible, read-only, or restricted.
    - View available actions for each resource.
    - Select action (Open, Download, Update, Delete) with live Zero-Trust PDP evaluation.
    """
    from django.db.models import Q
    role = request.user.normalized_role
    provider_filter = request.GET.get("provider", "").strip()
    tier_filter = request.GET.get("tier", "").strip()
    search_query = request.GET.get("q", "").strip()

    qs = CloudResource.objects.select_related('cloud_environment').filter(status="Active")
    if provider_filter in ["AWS", "Azure", "GCP"]:
        qs = qs.filter(cloud_environment__provider=provider_filter)
    if search_query:
        qs = qs.filter(
            Q(resource_name__icontains=search_query) |
            Q(description__icontains=search_query) |
            Q(resource_type__icontains=search_query)
        )

    from policies.policy_engine import (
        get_resource_permissions_map,
        get_resource_access_tier,
    )

    all_resources = list(qs.order_by("cloud_environment__provider", "id"))
    role_policies = AccessPolicy.objects.filter(role__iexact=role).order_by('id')
    policies_by_resource = {}
    for p in role_policies:
        policies_by_resource.setdefault(p.resource_id, []).append(p)

    trust_score = getattr(request.user, "trust_score", 100)
    last_risk = getattr(request.user, "last_risk_score", 0.0)
    is_blocked = getattr(request.user, "is_blocked", False)
    is_risk_blocked = bool(is_blocked or trust_score <= 20 or last_risk > 80)

    resources_list = []
    total_accessible = 0
    total_readonly = 0
    total_restricted = 0

    for r in all_resources:
        res_policies = policies_by_resource.get(r.id, [])
        allowed_actions = get_allowed_resource_actions(role, r, preloaded_policies=res_policies)
        is_allowed = len(allowed_actions) > 0

        tier, badge_class, status_label, reason_label = get_resource_access_tier(
            allowed_actions=allowed_actions,
            is_risk_blocked=is_risk_blocked
        )

        if tier == "Accessible":
            total_accessible += 1
        elif tier in ("Open-Only", "Read-Only"):
            total_readonly += 1
        else:
            total_restricted += 1

        if tier_filter:
            norm_filter = "Open-Only" if tier_filter in ("Open-Only", "Read-Only") else tier_filter
            norm_tier = "Open-Only" if tier in ("Open-Only", "Read-Only") else tier
            if norm_tier != norm_filter:
                continue

        resources_list.append({
            "resource": r,
            "is_allowed": is_allowed,
            "tier": tier,
            "badge_class": badge_class,
            "allowed_actions": allowed_actions,
            "status_label": status_label,
            "reason_label": reason_label,
            "is_risk_blocked": is_risk_blocked,
            "decision": "ALLOW" if is_allowed else "DENY",
        })

    environments = CloudEnvironment.objects.filter(status="Active").order_by("provider")
    trust_score = getattr(request.user, "trust_score", 100)
    last_risk = getattr(request.user, "last_risk_score", 0.0)

    return render(request, "employee_resources.html", {
        "resources_list": resources_list,
        "selected_provider": provider_filter,
        "selected_tier": tier_filter,
        "search_query": search_query,
        "environments": environments,
        "total_resources": len(all_resources),
        "total_accessible": total_accessible,
        "total_readonly": total_readonly,
        "total_restricted": total_restricted,
        "trust_score": trust_score,
        "last_risk": last_risk,
    })


@login_required(login_url="login")
def employee_trust_reset_view(request):
    """
    Action endpoint: Zero Trust Security Boundary.
    Personal Trust Scores CANNOT be restored by employees.
    Only a System Administrator can review security logs and restore Trust Scores.
    """
    if request.user.normalized_role != "Administrator":
        messages.error(
            request,
            "Access Denied: Personal Trust Scores cannot be restored by employees. Only a System Administrator can restore Trust Scores."
        )
        next_url = request.META.get('HTTP_REFERER') or "employee_resources"
        return redirect(next_url)

    if request.method == "POST":
        request.user.trust_score = 100
        request.user.last_risk_score = 0.0
        request.user.failed_attempts = 0
        request.user.save(update_fields=['trust_score', 'last_risk_score', 'failed_attempts'])
        messages.success(request, "Administrator Trust Score reset executed: Restored to 100/100 (Optimal Standing).")
    next_url = request.META.get('HTTP_REFERER') or "user_management"
    return redirect(next_url)


@admin_required
def admin_user_trust_reset_view(request, user_id):
    """
    Administrator endpoint: Restores a specific user's Trust Score back to 100/100 (Optimal Standing),
    clears accumulated security penalties, and resets failed attempt counters.
    """
    target_user = get_object_or_404(User, id=user_id)
    if request.method == "POST":
        target_user.trust_score = 100
        target_user.last_risk_score = 0.0
        target_user.failed_attempts = 0
        target_user.save(update_fields=['trust_score', 'last_risk_score', 'failed_attempts'])
        messages.success(
            request,
            f"Trust Score for {target_user.fullname or target_user.email} successfully restored to 100/100 (Optimal Standing)."
        )
    next_url = request.META.get('HTTP_REFERER') or "user_management"
    return redirect(next_url)


@login_required(login_url="login")
def employee_access_requests_view(request):
    """
    Access Requests Management (Requirement 4.4):
    - View submitted requests and their approval / rejection outcomes.
    - Submit requests for additional access to restricted resources with business reason.
    """
    status_filter = request.GET.get("status", "").strip()

    qs = AccessRequest.objects.filter(user=request.user).select_related(
        'cloud_environment', 'resource', 'reviewer'
    ).order_by("-created_at")

    if status_filter in ["Pending", "Approved", "Rejected"]:
        qs = qs.filter(status=status_filter)

    requests_list = list(qs)
    pending_count = AccessRequest.objects.filter(user=request.user, status="Pending").count()
    approved_count = AccessRequest.objects.filter(user=request.user, status="Approved").count()
    rejected_count = AccessRequest.objects.filter(user=request.user, status="Rejected").count()

    resources = CloudResource.objects.filter(status="Active").select_related("cloud_environment").order_by("resource_name")
    
    target_resource_id = request.GET.get("resource_id", "")
    target_action = normalize_action(request.GET.get("action", ACTION_OPEN))

    return render(request, "employee_access_requests.html", {
        "requests_list": requests_list,
        "selected_status": status_filter,
        "pending_count": pending_count,
        "approved_count": approved_count,
        "rejected_count": rejected_count,
        "resources": resources,
        "target_resource_id": target_resource_id,
        "target_action": target_action,
    })


@login_required(login_url="login")
def employee_access_request_create_view(request):
    """
    Action endpoint: Submit a request for additional access with business justification (Requirement 4.4).
    """
    if request.method != "POST":
        return redirect("employee_access_requests")

    resource_id = request.POST.get("resource_id")
    raw_action = request.POST.get("action", ACTION_OPEN)
    action = normalize_action(raw_action)
    business_reason = request.POST.get("business_reason", "").strip()
    is_ajax = request.headers.get("x-requested-with") == "XMLHttpRequest" or request.POST.get("ajax") == "1"

    if not resource_id or not business_reason:
        err_msg = "Target resource and business justification reason are required."
        if is_ajax:
            return JsonResponse({"status": "error", "message": err_msg}, status=400)
        messages.error(request, err_msg)
        return redirect("employee_access_requests")

    resource = get_object_or_404(CloudResource, id=resource_id)
    if action not in ALL_ACTIONS:
        err_msg = "Invalid action requested."
        if is_ajax:
            return JsonResponse({"status": "error", "message": err_msg}, status=400)
        messages.error(request, err_msg)
        return redirect("employee_access_requests")

    # Check for existing pending request
    pending_exists = AccessRequest.objects.filter(
        user=request.user,
        resource=resource,
        action=action,
        status="Pending"
    ).exists()

    if pending_exists:
        warn_msg = f"A pending request for '{resource.resource_name}' [{action}] already exists and is awaiting review."
        if is_ajax:
            return JsonResponse({"status": "warning", "message": warn_msg}, status=409)
        messages.warning(request, warn_msg)
        return redirect("employee_access_requests")

    new_req = AccessRequest.objects.create(
        user=request.user,
        cloud_environment=resource.cloud_environment,
        resource=resource,
        action=action,
        business_reason=business_reason,
        status="Pending"
    )

    success_msg = f"Access request #{new_req.id} for '{resource.resource_name}' [{action}] submitted. Pending Administrator approval."
    if is_ajax:
        return JsonResponse({
            "status": "success",
            "message": success_msg,
            "request_id": new_req.id,
            "resource_name": resource.resource_name,
            "action": action
        })
    messages.success(request, success_msg)
    return redirect("employee_access_requests")


@login_required(login_url="login")
def employee_security_status_view(request):
    """
    Security Status (Requirement 4.6):
    - View personal Trust Score and real-time security standing.
    - Receive relevant security notifications and alert history.
    - Monitor changes in personal security status and access outcomes.
    """
    trust_score = getattr(request.user, "trust_score", 100)
    last_risk = getattr(request.user, "last_risk_score", 0.0)

    if trust_score >= 80:
        trust_status = "HEALTHY / TRUSTED"
        trust_badge = "badge-allow"
        trust_color = "var(--success)"
        security_summary = "Your account is in good standing with zero or minimal compliance penalties. All assigned permissions are active."
    elif trust_score >= 50:
        trust_status = "ELEVATED RISK / CAUTION"
        trust_badge = "badge-warn"
        trust_color = "var(--warn)"
        security_summary = "Elevated risk detected due to recent unauthorized access requests or off-hour activity. Some high-sensitivity resources may be restricted."
    else:
        trust_status = "CRITICAL / RESTRICTED"
        trust_badge = "badge-deny"
        trust_color = "var(--danger)"
        security_summary = "Trust score depleted below security threshold. Multiple policy violations recorded. All sensitive resource access blocked by PDP."

    # Notifications & Alerts
    alerts = SecurityAlert.objects.filter(user=request.user).select_related('resource').order_by("-created_at")[:25]
    total_alerts = alerts.count()

    # Recent Denials (Trust Penalty Events)
    denied_events = AccessLog.objects.filter(
        user=request.user,
        decision="DENY"
    ).select_related('resource', 'resource__cloud_environment').order_by("-created_at")[:15]

    # Access Requests Outcomes
    recent_requests = AccessRequest.objects.filter(
        user=request.user
    ).select_related('resource', 'reviewer').order_by("-updated_at")[:10]

    # Total metrics
    total_access_attempts = AccessLog.objects.filter(user=request.user).count()
    allowed_attempts = AccessLog.objects.filter(user=request.user, decision="ALLOW").count()
    denied_attempts = AccessLog.objects.filter(user=request.user, decision="DENY").count()
    success_rate = round((allowed_attempts / total_access_attempts * 100), 1) if total_access_attempts > 0 else 100.0

    return render(request, "employee_security_status.html", {
        "trust_score": trust_score,
        "last_risk": last_risk,
        "trust_status": trust_status,
        "trust_badge": trust_badge,
        "trust_color": trust_color,
        "security_summary": security_summary,
        "alerts": alerts,
        "total_alerts": total_alerts,
        "denied_events": denied_events,
        "recent_requests": recent_requests,
        "total_access_attempts": total_access_attempts,
        "allowed_attempts": allowed_attempts,
        "denied_attempts": denied_attempts,
        "success_rate": success_rate,
    })


@login_required(login_url="login")
def employee_access_check_view(request):
    """
    JSON Zero-Trust evaluation endpoint (Requirement 4.3):
    Evaluates real-time Zero-Trust policy + risk score for requested resource & action.
    Returns structured decision, preview/download links on ALLOW, or denial reason & request button on DENY.
    """
    if request.method not in ["GET", "POST"]:
        return JsonResponse({"error": "POST or GET required"}, status=405)

    resource_id = request.POST.get("resource_id") or request.GET.get("resource_id")
    raw_action = request.POST.get("action") or request.GET.get("action") or ACTION_OPEN
    action = normalize_action(raw_action)

    resource = get_object_or_404(CloudResource.objects.select_related("cloud_environment"), pk=resource_id)
    context = get_context(request)

    decision, reason, risk_score = evaluate_resource_access(
        user=request.user,
        resource=resource,
        action=action,
        context=context
    )

    is_allow = (decision == "ALLOW")

    # ML Threat Prediction Result
    ml_result = context.get("ml_result")
    if not ml_result:
        from monitoring.ml_detector import evaluate_session_telemetry
        ml_result = evaluate_session_telemetry(context.get("session_features"))

    ml_label = ml_result.get("label", "UNAVAILABLE") if ml_result else "UNAVAILABLE"
    ml_attack_prob = round(float(ml_result.get("p_attack")), 4) if (ml_result and ml_result.get("p_attack") is not None) else None
    ml_source = ml_result.get("source", "measured") if ml_result else "measured"
    ml_is_suspicious = bool(ml_label == "SUSPICIOUS" or ml_result.get("is_suspicious", False)) if ml_result else False

    # Asynchronously refresh recent threat evaluation record for this user in background (skip admins)
    def _bg_update_anomaly(req_user):
        try:
            from monitoring.log_anomaly_detector import is_admin_user
            if is_admin_user(req_user):
                return
            from monitoring.models import AnomalyDetectionResult
            import json
            from django.utils import timezone
            import datetime
            from monitoring.log_anomaly_detector import get_log_anomaly_detector, extract_user_window_features
            detector = get_log_anomaly_detector()
            w_end = timezone.now().replace(second=0, microsecond=0)
            w_start = w_end - datetime.timedelta(hours=24.0)
            u_features = extract_user_window_features(user=req_user, window_start=w_start, window_end=timezone.now())
            t_score, r_score, is_susp, classification = detector.compute_threat_score(u_features)
            contributing = detector.identify_contributing_factors(u_features)
            AnomalyDetectionResult.objects.update_or_create(
                user=req_user,
                window_start=w_start,
                window_end=w_end,
                defaults={
                    'observation_hours': 24.0,
                    'anomaly_score': round(t_score, 4) if t_score is not None else None,
                    'raw_decision_score': round(r_score, 4) if r_score is not None else None,
                    'is_suspicious': is_susp,
                    'classification': classification,
                    'threshold': detector.threshold,
                    'feature_summary_json': json.dumps(u_features or {}),
                    'contributing_factors_json': json.dumps(contributing),
                    'investigation_status': 'PENDING' if classification != 'DETECTION_UNAVAILABLE' else 'TELEMETRY_UNAVAILABLE',
                }
            )
        except Exception as e:
            pass

    import threading
    threading.Thread(target=_bg_update_anomaly, args=(request.user,), daemon=True, name="zt-access-check-anomaly").start()

    # Content preview on permitted OPEN
    content_preview = ""
    if is_allow and action == ACTION_OPEN:
        if resource.file_path:
            try:
                from resources import storage
                abs_path = storage.resolve_absolute_file_path(resource.file_path, resource.cloud_environment)
                if abs_path and abs_path.is_file():
                    with open(abs_path, 'r', encoding='utf-8', errors='replace') as f:
                        content_preview = f.read(2000)
            except Exception as e:
                content_preview = f"[Error reading file: {str(e)}]"
        else:
            content_preview = resource.description or f"Simulated {resource.resource_type} running at {resource.resource_path}."

    return JsonResponse({
        "decision": decision,
        "reason": reason,
        "risk_score": risk_score,
        "trust_score": request.user.trust_score,
        "label": ml_label,
        "p_attack": ml_attack_prob,
        "source": ml_source,
        "prediction": ml_label,
        "attack_probability": ml_attack_prob,
        "is_attack": ml_is_suspicious,
        "is_suspicious": ml_is_suspicious,
        "connecting_ip": context.get("ip", "127.0.0.1"),
        "ip_reputation_score": context.get("session_features", {}).get("ip_reputation_score") if context.get("session_features") else None,
        "resource_id": resource.id,
        "resource_name": resource.resource_name,
        "resource_type": resource.resource_type,
        "cloud_provider": resource.cloud_environment.provider if resource.cloud_environment else "Local",
        "cloud_environment": resource.cloud_environment.name if resource.cloud_environment else "Default",
        "sensitivity": resource.sensitivity,
        "action": action,
        "is_allowed": is_allow,
        "resource_path": resource.resource_path if is_allow else None,
        "content_preview": content_preview,
        "download_url": f"/resource/{resource.id}/download/" if is_allow else None,
        "update_url": f"/resource/{resource.id}/update/" if is_allow else None,
        "can_request_access": not is_allow,
    })


@login_required(login_url="login")
def check_suspicious_employee_api(request):
    """
    Endpoint for Administrator: Checks if any employee has been flagged as suspicious.
    Returns popup trigger for admin: {"is_suspicious": True, "message": "The employee is suspicious"}
    """
    if request.user.normalized_role != "Administrator":
        return JsonResponse({"is_suspicious": False})

    from django.db.models import Q
    last_dismissed_id = int(request.session.get('last_dismissed_suspicious_alert_id', 0))

    # Check for any recent SecurityAlert for an Employee where alert_type is suspicious or risk_score >= 60
    alert = SecurityAlert.objects.filter(
        id__gt=last_dismissed_id,
        user__role__in=['EMPLOYEE', 'Employee', 'employee']
    ).filter(
        Q(alert_type__icontains="Suspicious") |
        Q(alert_type__icontains="Anomaly") |
        Q(risk_score__gte=60)
    ).order_by('-id').first()

    if alert:
        return JsonResponse({
            "is_suspicious": True,
            "alert_id": alert.id,
            "message": "The employee is suspicious"
        })

    # If admin hasn't dismissed yet, also check if any active employee is currently suspicious
    if not last_dismissed_id:
        has_suspicious_user = User.objects.filter(
            role__in=['EMPLOYEE', 'Employee', 'employee']
        ).filter(
            Q(last_risk_score__gte=60) | Q(trust_score__lt=50)
        ).exists()
        if has_suspicious_user:
            return JsonResponse({
                "is_suspicious": True,
                "alert_id": 1,
                "message": "The employee is suspicious"
            })

    return JsonResponse({"is_suspicious": False})


@login_required(login_url="login")
def dismiss_suspicious_alert_api(request):
    """
    Dismisses the current suspicious alert notification for the administrator's session.
    """
    if request.method == "POST":
        import json
        alert_id = 0
        try:
            body = json.loads(request.body)
            alert_id = int(body.get('alert_id', 0))
        except Exception:
            alert_id = int(request.POST.get('alert_id', 0))

        latest_id = SecurityAlert.objects.order_by('-id').values_list('id', flat=True).first() or 0
        effective_id = max(alert_id, latest_id, 1)

        request.session['last_dismissed_suspicious_alert_id'] = effective_id
        return JsonResponse({"status": "ok"})
    return JsonResponse({"error": "POST required"}, status=405)
