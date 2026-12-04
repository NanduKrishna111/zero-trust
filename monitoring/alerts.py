from .models import SecurityAlert


def create_security_alert(user=None, resource=None, alert_type="Security Event", message="", risk_score=0.0, ip_address="0.0.0.0"):
    """
    Helper function to dispatch and record security alerts.
    """
    return SecurityAlert.objects.create(
        user=user if (user and getattr(user, 'is_authenticated', False)) else None,
        resource=resource,
        alert_type=alert_type,
        message=message,
        risk_score=risk_score,
        ip_address=ip_address
    )
