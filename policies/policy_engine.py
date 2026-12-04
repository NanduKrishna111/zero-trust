from django.conf import settings
from resources.models import CloudResource
from .models import AccessPolicy
from monitoring.models import AccessLog, SecurityAlert
from .risk_engine import calculate_risk, apply_trust_penalty
from .actions import (
    ACTION_OPEN,
    ACTION_DOWNLOAD,
    ACTION_UPDATE,
    ACTION_DELETE,
    ALL_ACTIONS,
    ACTION_DISPLAY_LABELS,
    normalize_action,
    get_action_label,
)


def policy_decision(risk_score):
    """
    Decides the authentication level based on risk score.
    Returns: ALLOW, BLOCK
    """
    print(f"[POLICY] Evaluating Policy for Risk: {risk_score}")

    if risk_score > 80:
        return "BLOCK"
    else:
        return "ALLOW"


# Canonical Zero Trust Resource Actions
CANONICAL_ACTIONS = ALL_ACTIONS


def get_resource_permissions_map(role: str, resource_or_id, preloaded_policies=None) -> dict:
    """
    Computes canonical per-action permissions for a role on a given resource.
    Returns a dictionary mapping each canonical action to 'ALLOW' or 'DENY', e.g.:
      {'OPEN': 'ALLOW', 'DOWNLOAD': 'DENY', 'UPDATE': 'DENY', 'DELETE': 'DENY'}

    Handles legacy action aliases consistently.
    If preloaded_policies is provided, it uses those AccessPolicy objects;
    otherwise, it queries the database.
    Policies are evaluated in order of id/creation, so later records take precedence.
    """
    res_id = getattr(resource_or_id, 'id', resource_or_id)
    if preloaded_policies is None:
        policies = list(AccessPolicy.objects.filter(role__iexact=role, resource_id=res_id).order_by('id'))
    else:
        policies = sorted(preloaded_policies, key=lambda p: getattr(p, 'id', 0))

    # Initialize default-deny for all canonical actions
    perm_map = {act: "DENY" for act in ALL_ACTIONS}

    for p in policies:
        canonical_act = normalize_action(p.action)
        if canonical_act in perm_map:
            perm_map[canonical_act] = p.decision.upper()

    return perm_map


def get_allowed_resource_actions(role: str, resource_or_id, preloaded_policies=None) -> list:
    """
    Shared helper to compute allowed canonical actions for a role on a given resource.
    Returns list of canonical actions where decision == 'ALLOW'.
    """
    pmap = get_resource_permissions_map(role, resource_or_id, preloaded_policies=preloaded_policies)
    return [act for act in ALL_ACTIONS if pmap.get(act) == "ALLOW"]


def get_role_resource_action_decision(role: str, resource_or_id, action: str, preloaded_policies=None) -> str:
    """
    Returns 'ALLOW' or 'DENY' for a specific role, resource, and action,
    using canonical action mapping and default-deny principle.
    """
    canonical_act = normalize_action(action)
    perm_map = get_resource_permissions_map(role, resource_or_id, preloaded_policies=preloaded_policies)
    return perm_map.get(canonical_act, "DENY")


def get_resource_access_tier(allowed_actions: list, is_risk_blocked: bool = False):
    """
    Evaluates resource access tier and status badges based on allowed actions and risk gating.
    Returns:
      (tier, badge_class, status_label, reason_label)

    Zero Trust Rule:
      - If policy grants no actions -> Restricted ('No actions permitted for role').
      - If policy grants actions, but access is blocked by trust score depletion / high risk ->
          tier = 'Restricted', badge_class = 'badge-deny', status_label = 'BLOCKED BY RISK (...)',
          reason_label = 'Policy allows ..., blocked by risk threshold'.
      - If permitted with only OPEN -> tier = 'Open-Only', badge_class = 'badge-info', status_label = 'OPEN-ONLY'.
      - If permitted with multi-actions or update/download -> tier = 'Accessible', badge_class = 'badge-allow', status_label = 'ACCESSIBLE'.
    """
    if not allowed_actions:
        return (
            "Restricted",
            "badge-deny",
            "RESTRICTED",
            "No actions permitted for role"
        )

    if is_risk_blocked:
        return (
            "Restricted",
            "badge-deny",
            "RESTRICTED",
            "Policy allows, blocked by risk"
        )

    if set(allowed_actions) == {ACTION_OPEN}:
        return (
            "Open-Only",
            "badge-info",
            "OPEN-ONLY",
            "Open-only access permitted"
        )

    return (
        "Accessible",
        "badge-allow",
        "ACCESSIBLE",
        "Access permitted"
    )


def _record_security_alert(user, resource, alert_type, message, risk_score, ip_address, attack_probability=None):
    """Creates a SecurityAlert if an identical alert was not already created within the last 60 seconds."""
    from django.utils import timezone
    import datetime
    recent = SecurityAlert.objects.filter(
        user=user,
        resource=resource,
        alert_type=alert_type,
        created_at__gte=timezone.now() - datetime.timedelta(seconds=60)
    ).first()
    if not recent:
        return SecurityAlert.objects.create(
            user=user,
            resource=resource,
            alert_type=alert_type,
            message=message,
            risk_score=risk_score,
            ip_address=ip_address,
            attack_probability=attack_probability
        )
    return recent



def evaluate_resource_access(user, resource, action, context=None):
    """
    Evaluates a Zero Trust resource access request against defined AccessPolicy rules,
    user role, resource sensitivity, and contextual risk (PPT Slides 11-15).
    """
    if context is None:
        context = {}

    # Standardize to canonical four actions immediately
    action = normalize_action(action)

    if isinstance(resource, (int, str)) and str(resource).isdigit():
        resource = CloudResource.objects.filter(pk=int(resource)).select_related("cloud_environment").first()

    ip_address = context.get("ip", "0.0.0.0")
    device = context.get("device", "Unknown")
    location = context.get("location", "dynamic")
    time_hour = context.get("time", 12)

    # 1. Authentication Check
    is_blocked = getattr(user, 'is_blocked', False) if user else False
    if user is None or not getattr(user, 'is_authenticated', False) or not getattr(user, 'is_active', True) or is_blocked:
        risk_score = 100 if is_blocked else calculate_risk(context=context, resource=resource, action=action, decision="DENY")
        reason = "Account is locked out or blocked" if is_blocked else "Unauthenticated or inactive user"
        decision = "DENY"

        AccessLog.objects.create(
            user=user if (user and getattr(user, 'is_authenticated', False)) else None,
            resource=resource,
            action=action,
            decision=decision,
            reason=reason,
            device=device,
            ip_address=ip_address,
            location=location,
            time=time_hour,
            risk_score=risk_score
        )
        _record_security_alert(
            user=user if (user and getattr(user, 'is_authenticated', False)) else None,
            resource=resource,
            alert_type="Unauthorized access",
            message=f"Denied {action} request on {resource.resource_name if resource else 'Unknown'} by unauthenticated entity",
            risk_score=risk_score,
            ip_address=ip_address
        )
        return decision, reason, risk_score

    # 2. Extract Normalized Role
    role = getattr(user, 'normalized_role', 'Employee')

    # Count recent denied requests within the last 1 hour
    from django.utils import timezone
    import datetime
    one_hour_ago = timezone.now() - datetime.timedelta(hours=1)
    recent_denied_count = AccessLog.objects.filter(
        user=user,
        decision="DENY",
        created_at__gte=one_hour_ago
    ).count()

    # Zero Trust ML Session Telemetry Evaluation
    ml_result = context.get("ml_result") if (context and isinstance(context, dict)) else None
    ml_session_features = context.get("session_features") or context.get("telemetry") if (context and isinstance(context, dict)) else None
    req_obj = context.get("request") if isinstance(context, dict) else None

    from monitoring.ml_detector import extract_legitimate_session_features, evaluate_session_telemetry
    if not ml_result:
        if not ml_session_features:
            ml_session_features = extract_legitimate_session_features(request=req_obj, user=user, context=context)
        ml_result = evaluate_session_telemetry(ml_session_features)
    ml_attack_flagged = False
    raw_ml_prob = None
    if ml_result and ml_result.get("is_available"):
        raw_ml_prob = ml_result.get("p_attack")
        if ml_result.get("label") == "SUSPICIOUS" or ml_result.get("is_suspicious"):
            ml_attack_flagged = True

    if context is not None and isinstance(context, dict):
        context["ml_result"] = ml_result
        if ml_session_features:
            context["session_features"] = ml_session_features
            context["telemetry"] = ml_session_features

    # 3. Check Resource and Cloud Environment Active Status (Zero Trust Requirement 4)
    if resource is None:
        decision = "DENY"
        reason = "Resource unresolved or not specified"
        risk_score = calculate_risk(context=context, user=user, action=action, decision="DENY", recent_denied_count=recent_denied_count)
        apply_trust_penalty(user, 15)
        AccessLog.objects.create(
            user=user, resource=None, action=action, decision=decision, reason=reason,
            device=device, ip_address=ip_address, location=location, time=time_hour, risk_score=risk_score,
            attack_probability=raw_ml_prob
        )
        _record_security_alert(
            user=user, resource=None, alert_type="Unauthorized access",
            message=f"Denied {action} request: {reason}", risk_score=risk_score, ip_address=ip_address
        )
        return decision, reason, risk_score

    if getattr(resource, 'status', 'Active') != 'Active':
        decision = "DENY"
        reason = f"Access Denied: Resource '{resource.resource_name}' is inactive"
        risk_score = calculate_risk(context=context, user=user, resource=resource, action=action, decision="DENY", recent_denied_count=recent_denied_count)
        apply_trust_penalty(user, 15)
        AccessLog.objects.create(
            user=user, resource=resource, action=action, decision=decision, reason=reason,
            device=device, ip_address=ip_address, location=location, time=time_hour, risk_score=risk_score,
            attack_probability=raw_ml_prob
        )
        _record_security_alert(
            user=user, resource=resource, alert_type="Unauthorized access",
            message=f"Denied {action} request on inactive resource '{resource.resource_name}' by {user.email}",
            risk_score=risk_score, ip_address=ip_address
        )
        return decision, reason, risk_score

    if getattr(resource, 'cloud_environment', None) and getattr(resource.cloud_environment, 'status', 'Active') != 'Active':
        decision = "DENY"
        reason = f"Access Denied: Simulated Cloud Environment '{resource.cloud_environment.name}' is inactive"
        risk_score = calculate_risk(context=context, user=user, resource=resource, action=action, decision="DENY", recent_denied_count=recent_denied_count)
        apply_trust_penalty(user, 15)
        AccessLog.objects.create(
            user=user, resource=resource, action=action, decision=decision, reason=reason,
            device=device, ip_address=ip_address, location=location, time=time_hour, risk_score=risk_score,
            attack_probability=raw_ml_prob
        )
        _record_security_alert(
            user=user, resource=resource, alert_type="Unauthorized access",
            message=f"Denied {action} request: Cloud environment '{resource.cloud_environment.name}' is inactive",
            risk_score=risk_score, ip_address=ip_address
        )
        return decision, reason, risk_score

    # Pre-lookup configured policy for this role & resource
    policy_qs = list(AccessPolicy.objects.filter(role__iexact=role, resource=resource).order_by('id'))
    matching_policies = [p for p in policy_qs if normalize_action(p.action) == action]
    policy_decision_val = matching_policies[-1].decision.upper() if matching_policies else "DENY"

    # 4. Check if user's current accumulated risk score already exceeds threshold (> 80)
    current_user_risk = calculate_risk(
        context=context,
        user=user,
        resource=resource,
        action=action,
        recent_denied_count=recent_denied_count
    )

    if current_user_risk > 80:
        decision = "DENY"
        user_ts = getattr(user, 'trust_score', 0)
        action_label = get_action_label(action)
        if policy_decision_val == "ALLOW":
            reason = f"Policy allows {action_label}, blocked by risk threshold ({current_user_risk} > 80, Trust score depleted: {user_ts}/100)"
        else:
            reason = f"High risk anomaly: Trust score depleted (Score: {user_ts}/100, Risk: {current_user_risk})"

        # Deduct penalty if score not already zero
        if user_ts > 0:
            apply_trust_penalty(user, 10)

        AccessLog.objects.create(
            user=user,
            resource=resource,
            action=action,
            decision=decision,
            reason=reason,
            device=device,
            ip_address=ip_address,
            location=location,
            time=time_hour,
            risk_score=current_user_risk,
            attack_probability=raw_ml_prob
        )
        _record_security_alert(
            user=user,
            resource=resource,
            alert_type="High Risk Anomaly",
            message=f"High risk score ({current_user_risk}) blocked for {user.email} requesting {action} on {resource.resource_name}",
            risk_score=current_user_risk,
            ip_address=ip_address
        )
        return decision, reason, current_user_risk

    # 5. Policy Table Lookup
    if matching_policies:
        policy = matching_policies[-1]
        decision = policy.decision.upper()
        if decision == "ALLOW":
            reason = f"Policy matched: {role} + {resource.resource_name} + {action} = ALLOW"
        else:
            reason = f"Policy matched: {role} + {resource.resource_name} + {action} = DENY"
    else:
        # Default Deny Principle
        decision = "DENY"
        reason = f"Default Deny: No policy configured for role '{role}' on {resource.resource_name} for action '{action}'"

    # 5. Zero Trust ML Anomaly Detection Integration
    # If ENABLE_ML_ACCESS_BLOCK is enabled (default False), ML predictions can override ALLOW to DENY.
    # When disabled, ML threat telemetry is still evaluated, logged, and alerted without denying valid access.
    enable_ml_block = getattr(settings, 'ENABLE_ML_ACCESS_BLOCK', False)
    if enable_ml_block and ml_attack_flagged and decision == "ALLOW":
        attack_prob = raw_ml_prob if raw_ml_prob is not None else 0.0
        threshold = ml_result.get("threshold", 0.50) if ml_result else 0.50
        decision = "DENY"
        action_label = get_action_label(action)
        reason = f"ML Anomaly Detected: Policy allows {action_label}, blocked by ML anomaly ({attack_prob:.2f} >= {threshold:.2f})"

    # 6. Handle Penalties on DENY vs. Normal ALLOW
    if decision == "DENY":
        # Calculate Slide 15 penalties:
        # - Unauthorized request: -15
        # - Multiple denied requests: -20 (if >= 3)
        # - Sensitive resource: -10 (High/Critical)
        # - ML detected attack / suspicious activity: -25
        penalty = 25 if ml_attack_flagged else 15
        if recent_denied_count >= 3:
            penalty += 20
        if resource and getattr(resource, 'sensitivity', None) in ['High', 'Critical']:
            penalty += 10
        if device in [None, "Unknown", "unknown", ""]:
            penalty += 15

        # Decrease user's trust score in database
        apply_trust_penalty(user, penalty)

        # Calculate final risk score for this denied event
        risk_score = calculate_risk(
            context=context,
            user=user,
            resource=resource,
            action=action,
            decision="DENY",
            recent_denied_count=recent_denied_count
        )
    else:
        # ALLOWED request
        risk_score = calculate_risk(
            context=context,
            user=user,
            resource=resource,
            action=action,
            decision="ALLOW",
            recent_denied_count=recent_denied_count
        )

    # 7. Record Access Log with ML Attack Probability if evaluated
    raw_ml_prob = ml_result.get("p_attack") if (ml_result and ml_result.get("is_available")) else None
    telemetry_payload = None
    if ml_session_features and isinstance(ml_session_features, dict):
        import json
        telemetry_payload = json.dumps(ml_session_features)

    is_sim = bool(ml_result and ml_result.get("source") == "simulated")
    log_reason = f"[SIMULATED] {reason}" if is_sim and not reason.startswith("[SIMULATED]") else reason

    AccessLog.objects.create(
        user=user,
        resource=resource,
        action=action,
        decision=decision,
        reason=log_reason,
        device=device,
        ip_address=ip_address,
        location=location,
        time=time_hour,
        risk_score=risk_score,
        attack_probability=raw_ml_prob,
        telemetry_json=telemetry_payload
    )

    # 8. Generate Security Alert on DENY or Suspicious ML Activity
    if decision == "DENY" or ml_attack_flagged:
        if ml_attack_flagged:
            alert_type = "ML Suspicious Session Anomaly"
            attack_prob = ml_result.get("p_attack", 0.0) if ml_result else 0.0
            alert_msg = (
                f"ML detector flagged suspicious attack probability ({attack_prob:.2f}) "
                f"for user {user.email} requesting {action} on {resource.resource_name}."
            )
            if is_sim:
                alert_msg = f"[SIMULATED] {alert_msg}"
        elif recent_denied_count >= 3:
            alert_type = "Multiple denied requests"
            alert_msg = f"Denied {action} request on {resource.resource_name} for user {user.email} (Role: {role}). Reason: {reason}"
        else:
            alert_type = "Unauthorized access"
            alert_msg = f"Denied {action} request on {resource.resource_name} for user {user.email} (Role: {role}). Reason: {reason}"

        _record_security_alert(
            user=user,
            resource=resource,
            alert_type=alert_type,
            message=alert_msg,
            risk_score=risk_score,
            ip_address=ip_address,
            attack_probability=raw_ml_prob if ml_attack_flagged else None
        )

    # 9. Sync user's AI Threat Detection evaluation immediately (skip administrators)
    if user and getattr(user, 'is_authenticated', False):
        try:
            from monitoring.log_anomaly_detector import is_admin_user, get_log_anomaly_detector
            if not is_admin_user(user):
                get_log_anomaly_detector().analyze_user(user, hours=24.0, persist=True)
        except Exception:
            pass

    return decision, reason, risk_score
