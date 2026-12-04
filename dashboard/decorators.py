import datetime
import platform

from django.shortcuts import redirect
from django.contrib import messages


def get_context(request):
    """Shared context helper used by all apps."""
    from monitoring.middleware import get_client_ip
    from monitoring.ml_detector import extract_legitimate_session_features, parse_browser_type
    user = getattr(request, 'user', None) if request else None
    session_features = getattr(request, 'telemetry', None) if request else None
    if session_features is None:
        session_features = extract_legitimate_session_features(request, user)
    ua = request.META.get("HTTP_USER_AGENT", "") if request else ""
    browser = parse_browser_type(ua)
    node = platform.node()
    device_str = f"{node} ({browser})" if browser and browser != 'Unknown' else node
    return {
        "request": request,
        "time": datetime.datetime.now().hour,
        "device": device_str,
        "ip": get_client_ip(request),
        "location": "dynamic",
        "session_features": session_features,
    }



def admin_required(view_fn):
    """Decorator: must be logged in AND be Administrator."""
    def wrapper(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect("login")
        if request.user.normalized_role != "Administrator":
            messages.error(request, "Administrator access required.")
            return redirect("dashboard")
        return view_fn(request, *args, **kwargs)
    wrapper.__name__ = view_fn.__name__
    return wrapper


def manager_required(view_fn):
    """Decorator: must be logged in AND be Manager or Administrator."""
    def wrapper(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect("login")
        if request.user.normalized_role not in ("Manager", "Administrator"):
            messages.error(request, "Manager access required.")
            return redirect("dashboard")
        return view_fn(request, *args, **kwargs)
    wrapper.__name__ = view_fn.__name__
    return wrapper
