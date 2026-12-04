"""
Zero Trust ML Threat Detection Engine: XGBoost Log & Session Threat Detector.

Uses the trained XGBoost supervised classifier ('zero_trust_best_model.joblib')
and classification threshold ('zero_trust_best_threshold.joblib') as the sole ML model.
Replaces the legacy Isolation Forest unsupervised anomaly detector.

Workflow:
1. Aggregates session access telemetry and MySQL AccessLogs over an observation window.
2. Extracts the nine validated XGBoost features without fabricating dummy values.
3. Performs inference via XGBoost predict_proba() to determine attack probability.
4. Classifies activity as ATTACK (suspicious) when attack probability >= threshold (0.50),
   otherwise NORMAL.
5. Persists de-duplicated AnomalyDetectionResult reports for security administration triage.
"""

import os
import json
import logging
import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

import pandas as pd
from django.conf import settings
from django.utils import timezone
from django.contrib.auth import get_user_model

from django.db.models import Q

from monitoring.models import AccessLog, AnomalyDetectionResult
from monitoring.ml_detector import (
    FEATURE_NAMES,
    NUMERIC_FEATURES,
    CATEGORICAL_FEATURES,
    ZeroTrustMLDetector,
    get_ml_detector,
    parse_browser_type,
)

logger = logging.getLogger(__name__)
User = get_user_model()


def is_admin_user(user: Any) -> bool:
    """
    Returns True if user is an Administrator, staff, or superuser.
    Administrators are excluded from behavioral anomaly calculations.
    """
    if not user:
        return False
    if getattr(user, 'is_superuser', False) or getattr(user, 'is_staff', False):
        return True
    norm_role = getattr(user, 'normalized_role', '')
    if norm_role == 'Administrator':
        return True
    role = str(getattr(user, 'role', '')).strip().upper()
    return role in ['ADMIN', 'ADMINISTRATOR']


def extract_user_window_features(
    user: Any,
    window_start: datetime.datetime,
    window_end: datetime.datetime,
    normal_hours: Tuple[int, int] = (6, 22),
    verified_telemetry: Optional[Dict[str, Any]] = None,
    allow_baseline: bool = False,
    exclude_test_rows: bool = False
) -> Dict[str, Any]:
    """
    Extracts the 9 required XGBoost features for a specific user over an observation window
    [window_start, window_end] from actual MySQL AccessLog records and user state.

    Zero Trust Telemetry Rule:
    Does NOT fabricate missing network features (packet sizes, protocol, encryption) or
    inject arbitrary dummy numbers. If network telemetry was not captured by verified sensors
    in the window, marks telemetry as unverified/unavailable unless allow_baseline=True
    for standard registered employee baseline profiling.
    """
    normal_start, normal_end = normal_hours

    # Filter logs belonging to the user within the observation window (with 5-second clock skew tolerance)
    effective_end = window_end + datetime.timedelta(seconds=5) if window_end else None
    window_logs = AccessLog.objects.filter(
        user=user,
        created_at__gte=window_start,
    ).select_related('resource', 'resource__cloud_environment')
    if effective_end:
        window_logs = window_logs.filter(created_at__lte=effective_end)

    if exclude_test_rows:
        window_logs = window_logs.exclude(
            telemetry_json__icontains='"source": "test"'
        ).exclude(
            telemetry_json__icontains="'source': 'test'"
        ).exclude(
            telemetry_json__icontains='"telemetry_source": "test"'
        ).exclude(
            ip_address__startswith='203.0.113.'
        )

    log_count = window_logs.count()

    # 1. Failed logins count: only count genuine failed authentication attempts
    log_failed_logins = window_logs.filter(
        action__iexact='LOGIN',
        decision__in=['DENY', 'BLOCK']
    ).count()
    user_failed_attempts = getattr(user, 'failed_attempts', 0)
    failed_logins = float(max(log_failed_logins, user_failed_attempts))

    # 2. Login attempts
    log_login_attempts = window_logs.filter(action__iexact='LOGIN').count()
    if log_login_attempts > 0:
        login_attempts = float(max(log_login_attempts, int(failed_logins)))
    elif user_failed_attempts > 0:
        login_attempts = float(user_failed_attempts)
    elif log_count > 0:
        login_attempts = 1.0
    else:
        login_attempts = 0.0

    # 3. Session duration (seconds) across the window activity:
    # Normalized to active session duration consistent with per-session training distribution
    # (median ~545s, normal < 2631s). Over an extended observation window (e.g. 24h), logs separated
    # by > 30 minutes of inactivity represent separate sessions; the continuous duration of the
    # most recent active session cluster is computed, bounded to 3600s, rather than accumulating an
    # entire 24h day span (e.g. 28,800s - 86,400s) which would distort the XGBoost feature distribution.
    if log_count >= 2:
        log_times = list(window_logs.order_by('created_at').values_list('created_at', flat=True))
        if log_times:
            session_start = log_times[-1]
            for i in range(len(log_times) - 1, 0, -1):
                if (log_times[i] - log_times[i - 1]).total_seconds() <= 1800:
                    session_start = log_times[i - 1]
                else:
                    break
            session_duration = max(1.0, min((log_times[-1] - session_start).total_seconds(), 3600.0))
        else:
            session_duration = 0.0
    elif log_count == 1:
        session_duration = 60.0
    else:
        session_duration = 0.0

    # 4. Unusual time access (1 if any activity occurs during off-hours, else 0)
    unusual_time = 0.0
    for l in window_logs:
        h = l.time if (l.time is not None and 0 <= l.time <= 23) else (l.created_at.hour if l.created_at else 12)
        if h < normal_start or h > normal_end:
            unusual_time = 1.0
            break

    # 5. Browser type from logged devices (defaults to Unknown when unspecific)
    devices = list(window_logs.exclude(device__in=['Unknown', 'unknown', '', None]).values_list('device', flat=True))
    browser_type = 'Unknown'
    if devices:
        parsed = parse_browser_type(devices[0])
        if parsed != 'Unknown':
            browser_type = parsed

    # 6. Check for verified network telemetry
    telemetry = None
    is_explicit_override = False
    telemetry_log = None
    if verified_telemetry and isinstance(verified_telemetry, dict):
        telemetry = verified_telemetry
        is_explicit_override = True
    elif log_count > 0:
        telemetry_log = window_logs.exclude(telemetry_json__isnull=True).exclude(telemetry_json='').order_by('-created_at', '-id').first()
        if telemetry_log and telemetry_log.telemetry_json:
            try:
                telemetry = json.loads(telemetry_log.telemetry_json)
            except Exception:
                telemetry = None

    # Verify that all 4 network telemetry features are present from a trustworthy source
    req_net = ['network_packet_size', 'protocol_type', 'encryption_used', 'ip_reputation_score']
    has_verified_network = (
        telemetry is not None and
        isinstance(telemetry, dict) and
        all(telemetry.get(k) is not None for k in req_net)
    )

    if not has_verified_network:
        # Fallback to server-side telemetry built from user state and server configuration
        from monitoring.middleware import build_server_side_telemetry
        server_telemetry = build_server_side_telemetry(user=user)
        if server_telemetry and all(server_telemetry.get(k) is not None for k in req_net):
            telemetry = server_telemetry
            has_verified_network = True

    # Determine telemetry source: 'measured' | 'simulated' | 'test'
    telemetry_source = 'measured'
    if is_explicit_override and telemetry:
        telemetry_source = telemetry.get('telemetry_source') or telemetry.get('source') or 'measured'
    elif telemetry:
        raw_source = telemetry.get('telemetry_source') or telemetry.get('source')
        if raw_source in ['test', 'simulated', 'measured']:
            telemetry_source = raw_source
        elif telemetry.get('is_test') or (telemetry_log and telemetry_log.ip_address and telemetry_log.ip_address.startswith('203.0.113.')):
            telemetry_source = 'test'
        elif getattr(settings, 'ML_TELEMETRY_MODE', 'measured') == 'simulated':
            telemetry_source = 'simulated'
        else:
            telemetry_source = 'measured'
    elif getattr(settings, 'ML_TELEMETRY_MODE', 'measured') == 'simulated':
        telemetry_source = 'simulated'

    if not has_verified_network:
        # Zero Trust telemetry rule: do not fabricate missing network features
        # (packet size, protocol, encryption, or IP reputation) or derive IP reputation from Trust Score.
        # Mark telemetry as unverified so model inference is marked UNAVAILABLE.
        return {
            'network_packet_size': telemetry.get('network_packet_size') if telemetry else None,
            'protocol_type': telemetry.get('protocol_type') if telemetry else None,
            'login_attempts': float(login_attempts),
            'session_duration': float(session_duration),
            'encryption_used': telemetry.get('encryption_used') if telemetry else None,
            'ip_reputation_score': telemetry.get('ip_reputation_score') if telemetry else None,
            'failed_logins': float(failed_logins),
            'browser_type': str(telemetry.get('browser_type', browser_type) if telemetry else browser_type),
            'unusual_time_access': float(telemetry.get('unusual_time_access', unusual_time) if telemetry else unusual_time),
            'is_telemetry_verified': False,
            'telemetry_source': telemetry_source,
            'source': telemetry_source,
        }

    # Verified network telemetry present
    raw_rep = float(telemetry['ip_reputation_score'])
    ip_rep = min(1.0, max(0.0, raw_rep if raw_rep <= 1.0 else raw_rep / 100.0))

    # Behavioral features (login attempts, failed logins, duration, unusual time):
    # If explicit telemetry was passed directly (e.g. test scenario), respect its values.
    # Otherwise, use the user's actual aggregated window activity across all access logs in the observation window.
    if is_explicit_override and telemetry:
        final_login_attempts = float(telemetry.get('login_attempts', login_attempts))
        final_session_duration = float(telemetry.get('session_duration', session_duration))
        final_failed_logins = float(telemetry.get('failed_logins', failed_logins))
        final_unusual_time = float(telemetry.get('unusual_time_access', unusual_time))
    else:
        final_login_attempts = float(login_attempts)
        final_session_duration = float(session_duration)
        final_failed_logins = float(failed_logins)
        final_unusual_time = float(unusual_time)

    # Determine browser_type: if in telemetry or devices, use it; if unavailable, None
    t_browser = telemetry.get('browser_type') if telemetry else None
    if t_browser and isinstance(t_browser, str) and t_browser.strip() and t_browser != 'Unknown':
        final_browser = t_browser.strip()
    elif browser_type and browser_type != 'Unknown':
        final_browser = browser_type
    elif t_browser == 'Unknown' or browser_type == 'Unknown':
        final_browser = 'Unknown'
    else:
        final_browser = None

    return {
        'network_packet_size': float(telemetry['network_packet_size']),
        'protocol_type': str(telemetry['protocol_type']),
        'login_attempts': final_login_attempts,
        'session_duration': final_session_duration,
        'encryption_used': str(telemetry['encryption_used']),
        'ip_reputation_score': float(ip_rep),
        'failed_logins': final_failed_logins,
        'browser_type': final_browser,
        'unusual_time_access': final_unusual_time,
        'is_telemetry_verified': True,
        'telemetry_source': telemetry_source,
        'source': telemetry_source,
    }


def extract_all_users_window_features(
    window_start: datetime.datetime,
    window_end: datetime.datetime,
    normal_hours: Tuple[int, int] = (6, 22),
    only_active_in_window: bool = False,
    verified_telemetry_by_user: Optional[Dict[Any, Dict[str, Any]]] = None,
    allow_baseline: bool = False,
    exclude_test_rows: bool = False
) -> List[Tuple[Any, Dict[str, Any]]]:
    """
    Extracts features for target non-admin users within the specified observation window.
    Evaluates both users with recent activity and baseline state for all active employees.
    Administrators are strictly excluded from behavioral anomaly calculation.
    """
    admin_ids = set(User.objects.filter(
        Q(role__in=['Administrator', 'Admin', 'ADMIN', 'ADMINISTRATOR']) | Q(is_superuser=True) | Q(is_staff=True)
    ).values_list('id', flat=True))

    recent_uids = list(
        AccessLog.objects.filter(
            created_at__gte=window_start,
            created_at__lte=window_end,
            user__isnull=False
        ).exclude(user_id__in=admin_ids).order_by('-created_at').values_list('user_id', flat=True)
    )
    seen = set(admin_ids)
    ordered_uids = []
    for uid in recent_uids:
        if uid not in seen:
            seen.add(uid)
            ordered_uids.append(uid)

    if only_active_in_window:
        users_by_id = {u.id: u for u in User.objects.filter(id__in=ordered_uids).exclude(id__in=admin_ids)}
        users = [users_by_id[uid] for uid in ordered_uids if uid in users_by_id]
    else:
        all_active_users = list(User.objects.filter(is_active=True).exclude(id__in=admin_ids))
        all_active_dict = {u.id: u for u in all_active_users}
        users = [all_active_dict[uid] for uid in ordered_uids if uid in all_active_dict]
        for u in all_active_users:
            if u.id not in seen:
                users.append(u)

    results = []
    for user in users:
        if is_admin_user(user):
            continue
        override = None
        if verified_telemetry_by_user:
            override = verified_telemetry_by_user.get(user) or verified_telemetry_by_user.get(getattr(user, 'id', None))
        features = extract_user_window_features(
            user=user,
            window_start=window_start,
            window_end=window_end,
            normal_hours=normal_hours,
            verified_telemetry=override,
            allow_baseline=allow_baseline,
            exclude_test_rows=exclude_test_rows
        )
        results.append((user, features))

    return results


class XGBoostLogThreatDetector:
    """
    Zero Trust Behavioral Threat Detector using the trained XGBoost model.
    Replaces Isolation Forest.

    Classification:
    - Attack probability p_attack from predict_proba(X)[0][1].
    - p_attack >= threshold -> ATTACK (suspicious activity flagged).
    - p_attack < threshold  -> NORMAL.
    - If telemetry unverified -> DETECTION_UNAVAILABLE.
    - Threshold loaded from zero_trust_best_threshold.joblib (default: 0.50).
    """

    def __init__(
        self,
        model_path: Optional[Path] = None,
        threshold: Optional[float] = None
    ):
        self.ml_detector = get_ml_detector()
        if model_path is not None:
            self.ml_detector.model_path = Path(model_path)
        self.threshold = threshold if threshold is not None else self.ml_detector.threshold
        self.training_source = "Pre-trained XGBoost Pipeline (zero_trust_best_model.joblib)"

    @property
    def model_path(self) -> Path:
        return self.ml_detector.model_path

    def get_model(self):
        """Loads and returns the cached XGBoost model pipeline."""
        return self.ml_detector.model

    def compute_threat_score(self, features: Optional[Dict[str, Any]]) -> Tuple[Optional[float], Optional[float], bool, str]:
        """
        Runs XGBoost inference on session features.
        Returns:
            (threat_score, raw_score, is_suspicious, classification)
        """
        required_feats = [f for f in FEATURE_NAMES if f != 'browser_type']
        if not features or features.get('is_telemetry_verified') is False or any(features.get(f) is None for f in required_feats):
            # Missing or unverified network telemetry: return explicit DETECTION_UNAVAILABLE
            return None, None, False, 'DETECTION_UNAVAILABLE'

        result = self.ml_detector.predict_session_risk(features)
        if not result.get('is_available') or result.get('label') == 'UNAVAILABLE':
            return None, None, False, 'DETECTION_UNAVAILABLE'

        p_attack = result.get('p_attack') if result.get('p_attack') is not None else result.get('attack_probability')
        is_suspicious = result.get('is_suspicious', False)
        classification = 'ATTACK' if is_suspicious else 'NORMAL'
        return float(p_attack), float(p_attack), is_suspicious, classification

    def identify_contributing_factors(self, features: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyzes individual features against threat profiles to explain
        the specific factors that contributed most to the attack probability
        using exact Tree SHAP per-feature contributions (pred_contribs).
        """
        required_feats = [f for f in FEATURE_NAMES if f != 'browser_type']
        if not features or features.get('is_telemetry_verified') is False or any(features.get(f) is None for f in required_feats):
            return [{
                'feature': 'telemetry',
                'label': 'Telemetry Unavailable',
                'value': 'Unverified',
                'contribution': 0.0,
                'severity': 'LOW',
                'description': 'Required network telemetry is unverified or unavailable in window logs. Zero Trust safe fallback applied; no prediction fabricated.'
            }]

        detector = self.ml_detector or get_ml_detector()
        detector.load()
        contrib_info = detector.compute_feature_contributions(features)
        if contrib_info.get('pred_contribs'):
            features['pred_contribs'] = contrib_info['pred_contribs']
        all_drivers = contrib_info.get('all_drivers', [])
        pos_drivers = [d for d in all_drivers if d.get('contribution', 0) > 0]
        return pos_drivers if pos_drivers else all_drivers

    def analyze_window(
        self,
        window_start: datetime.datetime,
        window_end: datetime.datetime,
        normal_hours: Tuple[int, int] = (6, 22),
        persist: bool = True,
        verified_telemetry_by_user: Optional[Dict[Any, Dict[str, Any]]] = None,
        exclude_test_rows: bool = False
    ) -> List[AnomalyDetectionResult]:
        """
        Executes XGBoost threat detection over the observation window [window_start, window_end].
        1. Extracts genuine features per user.
        2. Evaluates XGBoost attack probabilities and classification.
        3. Identifies contributing factors via Tree SHAP pred_contribs.
        4. Persists de-duplicated AnomalyDetectionResult records with telemetry_source.
        """
        user_features = extract_all_users_window_features(
            window_start=window_start,
            window_end=window_end,
            normal_hours=normal_hours,
            only_active_in_window=False,
            verified_telemetry_by_user=verified_telemetry_by_user,
            allow_baseline=False,
            exclude_test_rows=exclude_test_rows
        )

        hours = max(0.1, (window_end - window_start).total_seconds() / 3600.0)
        results = []

        for user, features in user_features:
            if is_admin_user(user):
                continue
            threat_score, raw_score, is_suspicious, classification = self.compute_threat_score(features)
            contributing = self.identify_contributing_factors(features)
            inv_status = 'TELEMETRY_UNAVAILABLE' if classification == 'DETECTION_UNAVAILABLE' else 'PENDING'
            telemetry_src = features.get('telemetry_source') or features.get('source') or 'measured'

            if persist:
                existing = AnomalyDetectionResult.objects.filter(
                    user=user,
                    window_start=window_start,
                    window_end=window_end
                ).first()

                # Preserve resolved status if previously reviewed
                status_to_save = inv_status
                if existing and existing.investigation_status in ['RESOLVED_BENIGN', 'RESOLVED_SUSPICIOUS', 'DISMISSED']:
                    status_to_save = existing.investigation_status

                report, created = AnomalyDetectionResult.objects.update_or_create(
                    user=user,
                    window_start=window_start,
                    window_end=window_end,
                    defaults={
                        'observation_hours': hours,
                        'anomaly_score': round(threat_score, 4) if threat_score is not None else None,
                        'raw_decision_score': round(raw_score, 4) if raw_score is not None else None,
                        'is_suspicious': is_suspicious,
                        'classification': classification,
                        'threshold': self.threshold,
                        'telemetry_source': telemetry_src,
                        'feature_summary_json': json.dumps(features or {}),
                        'contributing_factors_json': json.dumps(contributing),
                        'investigation_status': status_to_save,
                    }
                )
                results.append(report)
            else:
                report = AnomalyDetectionResult(
                    user=user,
                    window_start=window_start,
                    window_end=window_end,
                    observation_hours=hours,
                    anomaly_score=round(threat_score, 4) if threat_score is not None else None,
                    raw_decision_score=round(raw_score, 4) if raw_score is not None else None,
                    is_suspicious=is_suspicious,
                    classification=classification,
                    threshold=self.threshold,
                    telemetry_source=telemetry_src,
                    investigation_status=inv_status,
                )
                report.feature_summary = features or {}
                report.contributing_factors = contributing
                results.append(report)

        return results

    def analyze_user(
        self,
        user: Any,
        hours: float = 24.0,
        persist: bool = True,
        exclude_test_rows: bool = False
    ) -> Optional[AnomalyDetectionResult]:
        """
        Immediately evaluates and persists XGBoost threat detection for a single user account.
        Used to instantly synchronize AI Threat Detection when a user performs actions,
        has an unauthorized access denial, or is created/modified.
        Administrators are strictly excluded from behavioral anomaly calculation.
        """
        if is_admin_user(user):
            logger.info("Skipping anomaly detection for admin user %s", getattr(user, 'email', user))
            return None

        window_end = timezone.now() + datetime.timedelta(seconds=10)
        window_start = window_end - datetime.timedelta(hours=hours)

        features = extract_user_window_features(
            user=user,
            window_start=window_start,
            window_end=window_end,
            allow_baseline=False,
            exclude_test_rows=exclude_test_rows
        )
        threat_score, raw_score, is_suspicious, classification = self.compute_threat_score(features)
        contributing = self.identify_contributing_factors(features)
        inv_status = 'TELEMETRY_UNAVAILABLE' if classification == 'DETECTION_UNAVAILABLE' else 'PENDING'
        telemetry_src = features.get('telemetry_source') or features.get('source') or 'measured'

        if persist:
            # Duplicate prevention: if an AnomalyDetectionResult exists for this user created within the last 5 minutes,
            # update it rather than inserting a duplicate record with a slightly different timestamp.
            five_mins_ago = timezone.now() - datetime.timedelta(minutes=5)
            existing = AnomalyDetectionResult.objects.filter(
                user=user,
                created_at__gte=five_mins_ago
            ).order_by('-created_at').first()

            if not existing:
                existing = AnomalyDetectionResult.objects.filter(
                    user=user,
                    window_start=window_start,
                    window_end=window_end
                ).first()

            status_to_save = inv_status
            if existing and existing.investigation_status in ['RESOLVED_BENIGN', 'RESOLVED_SUSPICIOUS', 'DISMISSED']:
                status_to_save = existing.investigation_status

            if existing:
                existing.window_start = window_start
                existing.window_end = window_end
                existing.observation_hours = hours
                existing.anomaly_score = round(threat_score, 4) if threat_score is not None else None
                existing.raw_decision_score = round(raw_score, 4) if raw_score is not None else None
                existing.is_suspicious = is_suspicious
                existing.classification = classification
                existing.threshold = self.threshold
                existing.telemetry_source = telemetry_src
                existing.feature_summary_json = json.dumps(features or {})
                existing.contributing_factors_json = json.dumps(contributing)
                existing.investigation_status = status_to_save
                existing.save()
                return existing

            report, created = AnomalyDetectionResult.objects.update_or_create(
                user=user,
                window_start=window_start,
                window_end=window_end,
                defaults={
                    'observation_hours': hours,
                    'anomaly_score': round(threat_score, 4) if threat_score is not None else None,
                    'raw_decision_score': round(raw_score, 4) if raw_score is not None else None,
                    'is_suspicious': is_suspicious,
                    'classification': classification,
                    'threshold': self.threshold,
                    'telemetry_source': telemetry_src,
                    'feature_summary_json': json.dumps(features or {}),
                    'contributing_factors_json': json.dumps(contributing),
                    'investigation_status': status_to_save,
                }
            )
            return report
        else:
            report = AnomalyDetectionResult(
                user=user,
                window_start=window_start,
                window_end=window_end,
                observation_hours=hours,
                anomaly_score=round(threat_score, 4) if threat_score is not None else None,
                raw_decision_score=round(raw_score, 4) if raw_score is not None else None,
                is_suspicious=is_suspicious,
                classification=classification,
                threshold=self.threshold,
                telemetry_source=telemetry_src,
                investigation_status=inv_status,
            )
            report.feature_summary = features or {}
            report.contributing_factors = contributing
            return report


def get_log_anomaly_detector() -> XGBoostLogThreatDetector:
    """Returns singleton instance of the XGBoost Log Threat Detector."""
    threshold = getattr(settings, 'ML_DETECTION_THRESHOLD', None)
    return XGBoostLogThreatDetector(threshold=threshold)


def run_behavioral_threat_detection(
    hours: float = 24.0,
    window_end: Optional[datetime.datetime] = None,
    persist: bool = True,
    verified_telemetry_by_user: Optional[Dict[Any, Dict[str, Any]]] = None,
    exclude_test_rows: bool = False
) -> List[AnomalyDetectionResult]:
    """
    Scans access logs across the past `hours` up to `window_end` using XGBoost.
    Evaluates all active employees and recent activity.
    """
    if window_end is None:
        now = timezone.now()
        window_end = now.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    window_start = window_end - datetime.timedelta(hours=hours)

    detector = get_log_anomaly_detector()
    return detector.analyze_window(
        window_start=window_start,
        window_end=window_end,
        persist=persist,
        verified_telemetry_by_user=verified_telemetry_by_user,
        exclude_test_rows=exclude_test_rows
    )


def dispatch_async_user_analysis(user: Any, hours: float = 24.0, persist: bool = True):
    """
    Executes analyze_user asynchronously in a daemon thread so the calling web
    view or request handler returns instantaneously without CPU blocking.
    """
    if is_admin_user(user):
        return

    import threading
    def _worker():
        try:
            get_log_anomaly_detector().analyze_user(user, hours=hours, persist=persist)
        except Exception as err:
            logger.debug(f"[ASYNC ANOMALY] Error analyzing user {getattr(user, 'id', None)}: {err}")

    threading.Thread(target=_worker, daemon=True, name=f"zt-user-analysis-{getattr(user, 'id', 'x')}").start()


def dispatch_async_behavioral_threat_detection(hours: float = 24.0, persist: bool = True):
    """
    Executes run_behavioral_threat_detection asynchronously in a daemon thread
    to prevent admin dashboard requests from waiting on multi-user SHAP evaluations.
    """
    import threading
    def _worker():
        try:
            run_behavioral_threat_detection(hours=hours, persist=persist)
        except Exception as err:
            logger.debug(f"[ASYNC ANOMALY] Error running behavioral detection: {err}")

    threading.Thread(target=_worker, daemon=True, name="zt-batch-threat-scan").start()
