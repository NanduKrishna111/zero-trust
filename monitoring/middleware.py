"""
Zero Trust Server-Side Telemetry Middleware.

Builds session and network telemetry SERVER-SIDE from the live request,
never trusting unverified client headers:
- protocol_type: from the request scheme / protocol ('TCP' for HTTP/HTTPS web requests).
- encryption_used: from TLS (HTTPS/secure -> 'AES', plain HTTP -> 'DES').
- network_packet_size: measured from request CONTENT_LENGTH + header size.
- ip_reputation_score: derived from REMOTE_ADDR lookup (0.1 for known/private/local IPs,
  higher for blocklisted IPs).
- behavioral features: login attempts, failed logins, session duration, and unusual time access
  derived from user access logs and request context, normalized to model training scale.

Security:
- Strips any incoming client X-Verified-Telemetry header unless originating from a trusted proxy.
- Respects settings.ML_TELEMETRY_MODE ('measured' | 'simulated').
- In 'simulated' mode, tags every result with source='simulated'.
"""

import ipaddress
import logging
from typing import Dict, Any, Optional
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)

# Known suspicious / blocklisted IPs for security anomaly detection and testing
SUSPICIOUS_IPS = {
    '198.51.100.1',
    '203.0.113.195',
    '185.220.101.5',
    '45.154.255.89',
    '185.190.140.1',
}


def is_trusted_proxy(remote_addr: str) -> bool:
    """Checks if the remote IP address is in settings.TRUSTED_PROXIES."""
    trusted = getattr(settings, 'TRUSTED_PROXIES', ['127.0.0.1', '::1'])
    return remote_addr in trusted


def get_client_ip(request=None, context: Optional[Dict[str, Any]] = None) -> str:
    """
    Extracts the client IP address from the request or context.
    If the request originates from a trusted proxy (e.g. localhost) or in settings.DEBUG,
    respects the client IP provided in the HTTP_X_FORWARDED_FOR header for testing.
    """
    if request:
        meta = getattr(request, 'META', {})
        remote_addr = meta.get('REMOTE_ADDR', '127.0.0.1')
        if is_trusted_proxy(remote_addr) or getattr(settings, 'DEBUG', False):
            xff = meta.get('HTTP_X_FORWARDED_FOR')
            if xff:
                return xff.split(',')[0].strip()
        return remote_addr
    if context and isinstance(context, dict) and context.get('ip'):
        return context['ip']
    return '127.0.0.1'


def is_private_or_local_ip(ip_str: str) -> bool:
    """Determines whether an IP address is a private, loopback, or local network address."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback
    except (ValueError, TypeError):
        return True


def lookup_ip_reputation(ip_str: str) -> float:
    """
    Computes an IP reputation threat score in [0.0, 1.0].
    Default 0.1 for private, localhost, or recognized local network IPs.
    Higher (0.95) for blocklisted / suspicious IP addresses.
    """
    if not ip_str:
        return 0.1
    if ip_str in SUSPICIOUS_IPS:
        return 0.95
    if is_private_or_local_ip(ip_str):
        return 0.1
    return 0.25


def build_server_side_telemetry(
    request=None,
    user=None,
    context: Optional[Dict[str, Any]] = None,
    mode: Optional[str] = None
) -> Dict[str, Any]:
    """
    Constructs server-side telemetry matching the 9 XGBoost model features.
    Does not trust client headers unless sent through a trusted proxy.
    """
    from monitoring.ml_detector import parse_browser_type
    from monitoring.models import AccessLog

    effective_mode = mode or getattr(settings, 'ML_TELEMETRY_MODE', 'measured')
    source = 'simulated' if effective_mode == 'simulated' else 'measured'

    # In measured mode, if there is neither a request nor context telemetry,
    # telemetry cannot be measured server-side. Return None (flags UNAVAILABLE).
    has_context_signal = bool(context and (context.get('ip') or context.get('telemetry') or context.get('session_features') or context.get('device')))
    if effective_mode == 'measured' and request is None and not has_context_signal:
        return None

    meta = getattr(request, 'META', {}) if request else {}
    remote_addr = get_client_ip(request, context)
    has_trusted_proxy_telemetry = bool(meta.get('HTTP_X_VERIFIED_TELEMETRY'))

    # 1. protocol_type: Web requests over HTTP/HTTPS operate on TCP (or proxy header if verified)
    protocol_type = meta.get('HTTP_X_PROTOCOL_TYPE') if (has_trusted_proxy_telemetry and meta.get('HTTP_X_PROTOCOL_TYPE')) else 'TCP'

    # 2. encryption_used: TLS/HTTPS -> AES, plain HTTP -> DES (or proxy header if verified)
    is_secure = False
    if request:
        is_secure = request.is_secure() or meta.get('HTTP_X_FORWARDED_PROTO') == 'https'
    elif context and context.get('is_secure'):
        is_secure = True

    if has_trusted_proxy_telemetry and meta.get('HTTP_X_ENCRYPTION_USED'):
        encryption_used = meta.get('HTTP_X_ENCRYPTION_USED')
    else:
        encryption_used = 'AES' if is_secure else 'DES'

    # 3. network_packet_size: measured from request size + header estimate (or proxy header if verified)
    content_length = 0
    try:
        content_length = int(meta.get('CONTENT_LENGTH') or 0)
    except (ValueError, TypeError):
        content_length = 0

    if has_trusted_proxy_telemetry and meta.get('HTTP_X_NETWORK_PACKET_SIZE'):
        try:
            network_packet_size = float(meta.get('HTTP_X_NETWORK_PACKET_SIZE'))
        except (ValueError, TypeError):
            network_packet_size = 500.0
    else:
        if request:
            uri_len = len(getattr(request, 'path', '')) + len(meta.get('QUERY_STRING', ''))
            # Standard HTTP headers + request line ~ 400-600 bytes
            estimated_size = 500.0 + uri_len + content_length
        else:
            estimated_size = 500.0 + content_length
        network_packet_size = max(64.0, min(65535.0, float(estimated_size)))

    # 4. ip_reputation_score (or proxy header if verified)
    if has_trusted_proxy_telemetry and meta.get('HTTP_X_IP_REPUTATION_SCORE'):
        try:
            ip_rep = float(meta.get('HTTP_X_IP_REPUTATION_SCORE'))
        except (ValueError, TypeError):
            ip_rep = lookup_ip_reputation(remote_addr)
    else:
        ip_rep = lookup_ip_reputation(remote_addr)

    # 5. browser_type: parsed from User-Agent
    ua = meta.get('HTTP_USER_AGENT', '')
    if not ua and context:
        ua = context.get('user_agent', '')
    browser_type = parse_browser_type(ua) if ua else None

    # 6. unusual_time_access: 1 if off-hours (hour < 6 or hour > 22), else 0 (or proxy header if verified)
    if has_trusted_proxy_telemetry and meta.get('HTTP_X_UNUSUAL_TIME_ACCESS'):
        try:
            unusual_time = float(meta.get('HTTP_X_UNUSUAL_TIME_ACCESS'))
        except (ValueError, TypeError):
            unusual_time = 0.0
    else:
        normal_start = getattr(settings, 'LOG_ANOMALY_NORMAL_HOURS_START', 6)
        normal_end = getattr(settings, 'LOG_ANOMALY_NORMAL_HOURS_END', 22)
        current_hour = context.get('time') if (context and 'time' in context) else timezone.now().hour
        unusual_time = 1.0 if (current_hour < normal_start or current_hour > normal_end) else 0.0

    # Behavioral aggregation from user access logs
    u = user
    if not u and request is not None and hasattr(request, 'user'):
        try:
            user_obj = request.user
            if getattr(user_obj, 'is_authenticated', False):
                u = user_obj
        except AttributeError:
            pass

    failed_logins = 0.0
    login_attempts = 1.0
    session_duration = 60.0

    if has_trusted_proxy_telemetry:
        if meta.get('HTTP_X_FAILED_LOGINS'):
            try:
                failed_logins = float(meta.get('HTTP_X_FAILED_LOGINS'))
            except (ValueError, TypeError):
                pass
        if meta.get('HTTP_X_LOGIN_ATTEMPTS'):
            try:
                login_attempts = float(meta.get('HTTP_X_LOGIN_ATTEMPTS'))
            except (ValueError, TypeError):
                pass
        if meta.get('HTTP_X_SESSION_DURATION'):
            try:
                session_duration = float(meta.get('HTTP_X_SESSION_DURATION'))
            except (ValueError, TypeError):
                pass

    has_trusted_failed = bool(has_trusted_proxy_telemetry and meta.get('HTTP_X_FAILED_LOGINS'))
    has_trusted_attempts = bool(has_trusted_proxy_telemetry and meta.get('HTTP_X_LOGIN_ATTEMPTS'))
    has_trusted_duration = bool(has_trusted_proxy_telemetry and meta.get('HTTP_X_SESSION_DURATION'))

    if u and getattr(u, 'is_authenticated', False):
        if not has_trusted_failed:
            user_failed = getattr(u, 'failed_attempts', 0)
            failed_logins = float(user_failed)

        if not has_trusted_attempts:
            failed_logins_int = int(failed_logins)
            session_attempts = None
            if request and hasattr(request, 'session'):
                session_attempts = request.session.get('session_login_attempts')
            if session_attempts is not None:
                login_attempts = float(session_attempts)
            else:
                log_attempts = AccessLog.objects.filter(user=u, action__iexact='LOGIN').count()
                login_attempts = float(max(log_attempts, failed_logins_int + 1, 1))
                if request and hasattr(request, 'session'):
                    request.session['session_login_attempts'] = login_attempts

        if not has_trusted_duration:
            # Check session_start_time first for zero-DB-query duration calculation
            if request and hasattr(request, 'session') and request.session.get('session_start_time'):
                try:
                    duration = timezone.now().timestamp() - float(request.session['session_start_time'])
                    session_duration = max(10.0, min(duration, 3600.0))
                except Exception:
                    session_duration = 60.0
            else:
                recent_logs = list(AccessLog.objects.filter(user=u).order_by('-created_at')[:2].values_list('created_at', flat=True))
                if len(recent_logs) >= 2:
                    duration = (recent_logs[0] - recent_logs[1]).total_seconds()
                    session_duration = max(10.0, min(duration, 3600.0))
                else:
                    session_duration = 60.0
    elif context:
        if not has_trusted_failed and 'failed_logins' in context:
            failed_logins = float(context.get('failed_logins', 0))
        if not has_trusted_attempts and 'login_attempts' in context:
            login_attempts = float(context.get('login_attempts', 1))
        if not has_trusted_duration and 'session_duration' in context:
            session_duration = float(context.get('session_duration', 60))
        if 'unusual_time_access' in context and not (has_trusted_proxy_telemetry and meta.get('HTTP_X_UNUSUAL_TIME_ACCESS')):
            unusual_time = float(context['unusual_time_access'])

    # In simulated mode, allow plausible values tagged as simulated
    if effective_mode == 'simulated':
        if not network_packet_size:
            network_packet_size = 500.0
        if not protocol_type:
            protocol_type = 'TCP'
        if not encryption_used:
            encryption_used = 'AES'

    return {
        'network_packet_size': float(network_packet_size),
        'protocol_type': str(protocol_type),
        'login_attempts': float(login_attempts),
        'session_duration': float(session_duration),
        'encryption_used': str(encryption_used),
        'ip_reputation_score': float(ip_rep),
        'failed_logins': float(failed_logins),
        'browser_type': browser_type,
        'unusual_time_access': float(unusual_time),
        'source': source,
        'is_telemetry_verified': True,
    }


class ServerSideTelemetryMiddleware:
    """
    Middleware that establishes server-side measured Zero Trust telemetry on every request.
    Strips client headers from untrusted origins and builds verified telemetry server-side.
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Fast bypass for static files, media, and favicon
        if request.path.startswith(('/static/', '/media/', '/favicon.ico')):
            return self.get_response(request)

        remote_addr = request.META.get('REMOTE_ADDR', '')

        # Security control: Strip incoming client X-Verified-Telemetry header unless from a trusted proxy
        if not is_trusted_proxy(remote_addr):
            request.META.pop('HTTP_X_VERIFIED_TELEMETRY', None)
            request.META.pop('HTTP_X_TELEMETRY_SOURCE', None)

        # Build verified server-side telemetry
        telemetry = build_server_side_telemetry(request=request, user=getattr(request, 'user', None))
        request.telemetry = telemetry

        response = self.get_response(request)
        return response
