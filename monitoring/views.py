import logging
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.utils import timezone
from django.conf import settings
from django.db.models import Q, Avg

from django.contrib.auth import get_user_model

from .models import AccessLog, SecurityAlert, AnomalyDetectionResult
from dashboard.decorators import admin_required

logger = logging.getLogger(__name__)
User = get_user_model()


@admin_required
def access_logs_view(request):
    logs = AccessLog.objects.select_related("user", "resource").order_by("-created_at")[:200]
    total_logs = AccessLog.objects.count()
    allow_count = AccessLog.objects.filter(decision="ALLOW").count()
    deny_count = AccessLog.objects.filter(decision="DENY").count()
    return render(request, "access_logs.html", {
        "logs": logs,
        "total_logs": total_logs,
        "allow_count": allow_count,
        "deny_count": deny_count,
    })


@admin_required
def security_alerts_view(request):
    alerts = SecurityAlert.objects.select_related("user", "resource").order_by("-created_at")[:200]
    total_alerts = SecurityAlert.objects.count()
    unauth_count = SecurityAlert.objects.filter(alert_type__icontains="Unauthorized").count()
    multi_deny_count = SecurityAlert.objects.filter(alert_type__icontains="Multiple").count()
    return render(request, "security_alerts.html", {
        "alerts": alerts,
        "total_alerts": total_alerts,
        "unauth_count": unauth_count,
        "multi_deny_count": multi_deny_count,
    })


@login_required(login_url="login")
def my_access_logs_view(request):
    """
    Employee Personal Access History (Requirement 4.5):
    - View personal access logs and request outcomes.
    - Review permitted and denied requests.
    - View denial reasons where appropriate.
    """
    from django.db.models import Q, Avg

    decision_filter = request.GET.get("decision", "").strip().upper()
    search_query = request.GET.get("q", "").strip()

    qs = AccessLog.objects.filter(user=request.user).select_related(
        "resource", "resource__cloud_environment"
    ).order_by("-created_at")

    total_logs = qs.count()
    allow_count = qs.filter(decision="ALLOW").count()
    deny_count = qs.filter(decision="DENY").count()
    avg_risk = round(qs.aggregate(Avg("risk_score"))["risk_score__avg"] or 0.0, 1)

    if decision_filter in ["ALLOW", "DENY"]:
        qs = qs.filter(decision=decision_filter)

    if search_query:
        qs = qs.filter(
            Q(resource__resource_name__icontains=search_query) |
            Q(action__icontains=search_query) |
            Q(reason__icontains=search_query) |
            Q(ip_address__icontains=search_query)
        )

    logs = qs[:150]

    return render(request, "my_access_logs.html", {
        "logs": logs,
        "total_logs": total_logs,
        "allow_count": allow_count,
        "deny_count": deny_count,
        "avg_risk": avg_risk,
        "selected_decision": decision_filter,
        "search_query": search_query,
    })


@admin_required
def anomaly_detection_view(request):
    """
    Administrator dashboard view for AI Threat Detection — XGBoost.
    Consolidates account and session threat detection into a single unified module.
    Displays real stored results, scores, telemetry, contributing factors, and investigation workflow.
    Supports manual analysis trigger over configurable observation windows using the trained
    XGBoost model pipeline.
    """
    if request.method == "POST":
        hours_str = request.POST.get("observation_hours", "24")
        try:
            hours = float(hours_str)
        except (ValueError, TypeError):
            hours = 24.0

        from .log_anomaly_detector import run_behavioral_threat_detection
        exclude_test_post = request.POST.get("exclude_test", "") == "1"
        reports = run_behavioral_threat_detection(hours=hours, persist=True, exclude_test_rows=exclude_test_post)
        messages.success(
            request,
            f"AI Threat Detection scan (XGBoost) completed across {hours:g}-hour observation window. "
            f"Evaluated {len(reports)} user accounts."
        )
        return redirect("log_anomalies")

    # Exclude Administrators from anomaly detection (Zero Trust: admins not subject to behavioral anomaly scoring)
    admin_filter = Q(role__in=['Administrator', 'Admin', 'ADMIN', 'ADMINISTRATOR']) | Q(is_superuser=True) | Q(is_staff=True)
    admin_res_filter = Q(user__role__in=['Administrator', 'Admin', 'ADMIN', 'ADMINISTRATOR']) | Q(user__is_superuser=True) | Q(user__is_staff=True)
    admin_uids = set(User.objects.filter(admin_filter).values_list("id", flat=True))

    # Automatically evaluate recent activity if new AccessLogs exist since last analysis,
    # OR if any active employee lacks an AI Threat Detection evaluation.
    active_user_ids = set(User.objects.filter(is_active=True).exclude(admin_filter).values_list("id", flat=True))
    evaluated_user_ids = set(AnomalyDetectionResult.objects.exclude(admin_res_filter).values_list("user_id", flat=True))
    missing_user_ids = active_user_ids - evaluated_user_ids

    needs_sync = False
    if missing_user_ids:
        needs_sync = True
    else:
        latest_log = AccessLog.objects.exclude(user_id__in=admin_uids).order_by("-created_at").first()
        latest_result = AnomalyDetectionResult.objects.exclude(admin_res_filter).order_by("-created_at").first()
        if latest_log:
            if not latest_result or latest_log.created_at > latest_result.created_at:
                needs_sync = True
            else:
                for uid in AccessLog.objects.exclude(user_id__in=admin_uids).order_by("-created_at").values_list("user_id", flat=True).distinct()[:15]:
                    if uid:
                        u_log = AccessLog.objects.filter(user_id=uid).order_by("-created_at").first()
                        u_res = AnomalyDetectionResult.objects.filter(user_id=uid).order_by("-created_at").first()
                        if u_log and (not u_res or u_log.created_at > u_res.created_at):
                            needs_sync = True
                            break

    if needs_sync:
        try:
            from .log_anomaly_detector import run_behavioral_threat_detection
            run_behavioral_threat_detection(hours=24.0, persist=True)
        except Exception as e:
            logger.warning(f"Automatic anomaly sync encountered: {e}")

    # Unified filters
    status_filter = request.GET.get("status", "").strip()
    suspicious_only = request.GET.get("suspicious_only", "").strip()
    view_all = request.GET.get("all", "").strip()
    source_filter = request.GET.get("source", "").strip()
    exclude_test = request.GET.get("exclude_test", "").strip() == "1"

    qs = AnomalyDetectionResult.objects.select_related("user", "reviewed_by").exclude(admin_res_filter).order_by("-updated_at", "-created_at")

    if status_filter == "RESOLVED":
        qs = qs.filter(investigation_status__in=["RESOLVED_BENIGN", "RESOLVED_SUSPICIOUS", "DISMISSED"])
    elif status_filter:
        qs = qs.filter(investigation_status=status_filter)

    if suspicious_only == "1":
        qs = qs.filter(is_suspicious=True)

    if source_filter in ["measured", "simulated", "test"]:
        qs = qs.filter(telemetry_source=source_filter)

    if exclude_test:
        qs = qs.exclude(telemetry_source="test")

    if view_all == "1":
        results = qs[:150]
    else:
        # Latest distinct threat evaluation per user account:
        # Prioritizes the user who was most recently active / tested at the very top.
        seen_user_ids = set()
        distinct_results = []
        for r in qs:
            uid = r.user_id
            if uid and uid not in seen_user_ids:
                seen_user_ids.add(uid)
                distinct_results.append(r)

        # When viewing the default user dashboard, ensure all active employees have at least one evaluation record
        if not status_filter and not suspicious_only and not view_all and not source_filter and not exclude_test:
            all_evaluated = set(AnomalyDetectionResult.objects.exclude(admin_res_filter).values_list("user_id", flat=True))
            missing_employees = User.objects.filter(is_active=True).exclude(admin_filter).exclude(id__in=all_evaluated)
            if missing_employees.exists():
                try:
                    from .log_anomaly_detector import run_behavioral_threat_detection
                    run_behavioral_threat_detection(hours=24.0, persist=True)
                    qs_refreshed = AnomalyDetectionResult.objects.select_related("user", "reviewed_by").exclude(admin_res_filter).order_by("-updated_at", "-created_at")
                    seen_user_ids = set()
                    distinct_results = []
                    for r in qs_refreshed:
                        uid = r.user_id
                        if uid and uid not in seen_user_ids:
                            seen_user_ids.add(uid)
                            distinct_results.append(r)
                except Exception:
                    pass

        results = distinct_results

    # Calculate unified dashboard metrics from database records (excluding admin users)
    base_results = AnomalyDetectionResult.objects.exclude(admin_res_filter)
    total_evals = base_results.count()
    suspicious_count = base_results.filter(is_suspicious=True).count()
    pending_count = base_results.filter(investigation_status="PENDING").count()
    under_investigation_count = base_results.filter(investigation_status="UNDER_INVESTIGATION").count()
    resolved_count = base_results.filter(
        investigation_status__in=["RESOLVED_BENIGN", "RESOLVED_SUSPICIOUS", "DISMISSED"]
    ).count()

    # Shared XGBoost model information
    from .ml_detector import get_ml_detector
    xgboost_detector = get_ml_detector()
    xgboost_detector.load()
    model_is_available = xgboost_detector.model is not None
    threshold = xgboost_detector.threshold
    model_filename = xgboost_detector.model_filename

    return render(request, "anomaly_detection.html", {
        "results": results,
        "total_evals": total_evals,
        "suspicious_count": suspicious_count,
        "pending_count": pending_count,
        "under_investigation_count": under_investigation_count,
        "resolved_count": resolved_count,
        "threshold": threshold,
        "model_filename": model_filename,
        "model_is_available": model_is_available,
        "status_choices": AnomalyDetectionResult.INVESTIGATION_STATUS_CHOICES,
        "selected_status": status_filter,
        "suspicious_only": suspicious_only,
        "source_filter": source_filter,
        "exclude_test": exclude_test,
    })


@admin_required
def anomaly_update_status_view(request, result_id):
    """
    Administrator endpoint to update the investigation workflow status and notes
    for a specific anomaly detection report.
    """
    if request.method == "POST":
        report = get_object_or_404(AnomalyDetectionResult, id=result_id)
        new_status = request.POST.get("investigation_status") or request.POST.get("status") or report.investigation_status
        notes = (request.POST.get("investigation_notes") or request.POST.get("notes") or "").strip()

        valid_choices = [c[0] for c in AnomalyDetectionResult.INVESTIGATION_STATUS_CHOICES]
        if new_status in valid_choices:
            report.investigation_status = new_status
            if notes:
                report.investigation_notes = notes
            report.reviewed_by = request.user
            report.reviewed_at = timezone.now()
            report.save()
            messages.success(request, f"Investigation status for Report #{report.id} ({report.user.email if report.user else 'User'}) updated to {report.get_investigation_status_display()}.")
        else:
            messages.error(request, "Invalid investigation status selected.")
    return redirect("log_anomalies")

