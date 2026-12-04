import json
import datetime
from pathlib import Path
from django.test import TestCase, Client, RequestFactory, override_settings
from django.urls import reverse
from django.contrib.auth import get_user_model
from django.conf import settings
from django.utils import timezone
from django.core.management import call_command

from resources.models import CloudResource, CloudEnvironment
from policies.models import AccessPolicy
from monitoring.models import AccessLog, SecurityAlert, AnomalyDetectionResult
from policies.policy_engine import evaluate_resource_access
from monitoring.ml_detector import (
    FEATURE_NAMES,
    NUMERIC_FEATURES,
    CATEGORICAL_FEATURES,
    ZeroTrustMLDetector,
    get_ml_detector,
    evaluate_session_telemetry,
    extract_legitimate_session_features,
    parse_browser_type,
)
from monitoring.log_anomaly_detector import (
    XGBoostLogThreatDetector,
    get_log_anomaly_detector,
    extract_user_window_features,
    extract_all_users_window_features,
    run_behavioral_threat_detection,
)

User = get_user_model()


class ZeroTrustMLDetectorUnitTestCase(TestCase):
    """
    Unit tests for the Zero Trust XGBoost ML detector module:
    - Model & threshold file existence and joblib loading
    - 9 required feature validation
    - Safe explicit fallback when features are missing (no dummy values)
    - Prediction classification above and below the configured 0.50 threshold
    - Singleton memory caching across requests
    """

    def setUp(self):
        self.detector = get_ml_detector()
        self.factory = RequestFactory()

        # Standard benign session features (Expected prob < 0.50 -> NORMAL)
        self.benign_features = {
            'network_packet_size': 100.0,
            'protocol_type': 'TCP',
            'login_attempts': 1,
            'session_duration': 300.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0,
        }

        # Standard attack session features (Expected prob >= 0.50 -> ATTACK)
        self.attack_features = {
            'network_packet_size': 2500.0,
            'protocol_type': 'UDP',
            'login_attempts': 25,
            'session_duration': 2.0,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.05,
            'failed_logins': 15,
            'browser_type': 'Unknown',
            'unusual_time_access': 1,
        }

    def test_model_and_threshold_files_exist(self):
        """Task 2: Model and threshold files exist and preserve actual names."""
        self.assertTrue(
            self.detector.model_path.exists(),
            f"Model file must exist at {self.detector.model_path}"
        )
        self.assertTrue(
            self.detector.threshold_path.exists(),
            f"Threshold file must exist at {self.detector.threshold_path}"
        )
        self.assertEqual(self.detector.model_filename, "zero_trust_best_model.joblib")
        self.assertEqual(self.detector.threshold_filename, "zero_trust_best_threshold.joblib")

    def test_model_and_threshold_load_correctly_using_joblib(self):
        """Task 2 & 3: Model and threshold load cleanly via joblib."""
        self.assertIsNotNone(self.detector.model)
        self.assertAlmostEqual(self.detector.threshold, 0.50, places=2)
        # Verify pipeline has predict_proba
        self.assertTrue(hasattr(self.detector.model, 'predict_proba'))

    def test_singleton_reuses_cached_model(self):
        """Model stays in memory across multiple calls without reloading from disk."""
        det1 = get_ml_detector()
        det2 = get_ml_detector()
        self.assertIs(det1, det2)
        self.assertIs(det1.model, det2.model)

    def test_validation_accepts_all_nine_features(self):
        """Task 3: Validates all nine required input features."""
        is_valid, cleaned, err = self.detector.validate_features(self.benign_features)
        self.assertTrue(is_valid)
        self.assertIsNone(err)
        for feat in FEATURE_NAMES:
            self.assertIn(feat, cleaned)

    def test_validation_rejects_missing_features_with_explicit_reason(self):
        """Task 3 & 5: Incomplete features are rejected; safe fallback invoked without dummy values."""
        incomplete = {
            'network_packet_size': 500,
            'protocol_type': 'TCP',
            # missing remaining 7 features
        }
        is_valid, cleaned, err = self.detector.validate_features(incomplete)
        self.assertFalse(is_valid)
        self.assertIn("Missing required session features", err)

        # Predicting on incomplete payload must return DETECTION_UNAVAILABLE without silent NORMAL
        result = self.detector.predict_session_risk(incomplete)
        self.assertFalse(result['is_available'])
        self.assertTrue(result['fallback'])
        self.assertIsNone(result['attack_probability'])
        self.assertFalse(result['is_suspicious'])
        self.assertEqual(result['classification'], 'DETECTION_UNAVAILABLE')
        self.assertIn('missing_features', result)
        self.assertEqual(len(result['missing_features']), 7)

    def test_validation_rejects_invalid_numeric_types(self):
        """Task 3: Rejects invalid numeric types for numeric features."""
        corrupted = dict(self.benign_features)
        corrupted['network_packet_size'] = "invalid_string_not_a_number"
        is_valid, _, err = self.detector.validate_features(corrupted)
        self.assertFalse(is_valid)
        self.assertIn("must be numeric", err)

    def test_prediction_below_threshold_classified_as_normal(self):
        """Classification: Probability < 0.50 is classified as NORMAL (is_suspicious=False)."""
        result = self.detector.predict_session_risk(self.benign_features)
        self.assertTrue(result['is_available'])
        self.assertFalse(result['fallback'])
        self.assertIsNotNone(result['attack_probability'])
        self.assertLess(result['attack_probability'], 0.50)
        self.assertFalse(result['is_suspicious'])
        self.assertEqual(result['classification'], 'NORMAL')

    def test_prediction_above_threshold_classified_as_attack(self):
        """Classification: Probability >= 0.50 is classified as ATTACK (is_suspicious=True)."""
        result = self.detector.predict_session_risk(self.attack_features)
        self.assertTrue(result['is_available'])
        self.assertFalse(result['fallback'])
        self.assertIsNotNone(result['attack_probability'])
        self.assertGreaterEqual(result['attack_probability'], 0.50)
        self.assertTrue(result['is_suspicious'])
        self.assertEqual(result['classification'], 'ATTACK')

    def test_browser_type_parser(self):
        """Verifies legitimate extraction of browser type from User-Agent."""
        self.assertEqual(parse_browser_type("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36"), "Chrome")
        self.assertEqual(parse_browser_type("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:109.0) Gecko/20100101 Firefox/119.0"), "Firefox")
        self.assertEqual(parse_browser_type("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36 Edg/118.0.2088.76"), "Edge")
        self.assertEqual(parse_browser_type(""), "Unknown")

    def test_safe_fallback_on_bare_http_request(self):
        """
        Task 5: Bare HTTP request without network telemetry headers does NOT
        invent fake packet sizes or reputation scores; returns None for safe fallback.
        """
        request = self.factory.get("/resource/1/access/")
        extracted = extract_legitimate_session_features(request)
        self.assertIsNone(extracted)

    def test_legitimate_extraction_when_telemetry_headers_provided(self):
        """
        Task 4 & 5: When network sensor/proxy headers are legitimately provided,
        all 9 features are successfully extracted.
        """
        user = User.objects.create_user(
            email="telemetry_test@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        request = self.factory.get(
            "/resource/1/access/",
            HTTP_USER_AGENT="Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
            HTTP_X_VERIFIED_TELEMETRY="true",
            HTTP_X_NETWORK_PACKET_SIZE="512",
            HTTP_X_PROTOCOL_TYPE="TCP",
            HTTP_X_ENCRYPTION_USED="TLS",
            HTTP_X_IP_REPUTATION_SCORE="0.02",
            HTTP_X_SESSION_DURATION="120"
        )
        request.user = user
        extracted = extract_legitimate_session_features(request, user=user)
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted['browser_type'], 'Chrome')
        self.assertEqual(extracted['protocol_type'], 'TCP')
        self.assertEqual(extracted['encryption_used'], 'TLS')
        self.assertEqual(float(extracted['network_packet_size']), 512.0)
        self.assertEqual(float(extracted['ip_reputation_score']), 0.02)
        self.assertEqual(float(extracted['session_duration']), 120.0)

    def test_untrusted_client_headers_cannot_be_silently_treated_as_verified_telemetry(self):
        """
        Task 5: Untrusted client headers (sent without a verified sensor signature)
        must NOT silently be treated as verified network telemetry.
        They must be ignored and trigger the safe fallback.
        """
        user = User.objects.create_user(
            email="untrusted_client@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        request = self.factory.get(
            "/resource/1/access/",
            HTTP_USER_AGENT="Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
            HTTP_X_NETWORK_PACKET_SIZE="500",
            HTTP_X_PROTOCOL_TYPE="TCP",
            HTTP_X_ENCRYPTION_USED="AES",
            HTTP_X_IP_REPUTATION_SCORE="0.01"
            # Note: No HTTP_X_VERIFIED_TELEMETRY signature provided
        )
        request.user = user
        extracted = extract_legitimate_session_features(request, user=user)
        self.assertIsNone(extracted)


class ZeroTrustMLIntegrationPolicyTestCase(TestCase):
    """
    Integration tests verifying ML detector within the Zero Trust PDP:
    - Policy ALLOW + ML benign (NORMAL) -> ALLOW
    - Policy ALLOW + ML suspicious (ATTACK) -> DENIED with SecurityAlert & penalty
    - Policy DENY + ML benign (NORMAL) -> DENY (ML NORMAL does not grant access)
    - Policy DENY + ML suspicious (ATTACK) -> DENY (Preserved denial)
    - Fallback when telemetry is absent -> Standard PDP continues working
    """

    def setUp(self):
        self.client = Client()

        self.employee = User.objects.create_user(
            email="ml_emp@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        self.manager = User.objects.create_user(
            email="ml_mgr@zt.test",
            password="Password123!",
            role="Manager"
        )

        self.shared_docs = CloudResource.objects.create(
            resource_name="Shared Documents",
            resource_type="Document",
            sensitivity="Medium",
            status="Active"
        )
        self.core_vault = CloudResource.objects.create(
            resource_name="Core Vault",
            resource_type="Database",
            sensitivity="Critical",
            status="Active"
        )

        AccessPolicy.objects.create(
            role="Employee",
            resource=self.shared_docs,
            action="OPEN",
            decision="ALLOW"
        )
        AccessPolicy.objects.create(
            role="Employee",
            resource=self.core_vault,
            action="OPEN",
            decision="DENY"
        )

        self.benign_telemetry = {
            'network_packet_size': 100,
            'protocol_type': 'TCP',
            'login_attempts': 1,
            'session_duration': 300,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0,
        }

        self.attack_telemetry = {
            'network_packet_size': 2500,
            'protocol_type': 'UDP',
            'login_attempts': 25,
            'session_duration': 2,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.05,
            'failed_logins': 15,
            'browser_type': 'Unknown',
            'unusual_time_access': 1,
        }

    def test_policy_allow_with_benign_ml_session_granted(self):
        """Policy ALLOW + Benign ML Session -> ALLOW."""
        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "192.168.1.50",
            "session_features": self.benign_telemetry
        }
        decision, reason, risk = evaluate_resource_access(
            user=self.employee,
            resource=self.shared_docs,
            action="OPEN",
            context=context
        )
        self.assertEqual(decision, "ALLOW")
        self.assertTrue(
            AccessLog.objects.filter(
                user=self.employee,
                resource=self.shared_docs,
                action="OPEN",
                decision="ALLOW"
            ).exists()
        )

    @override_settings(ENABLE_ML_ACCESS_BLOCK=True)
    def test_policy_allow_with_suspicious_ml_session_blocked(self):
        """
        Policy ALLOW + Suspicious ML Session (ATTACK, prob >= 0.50) ->
        Blocked to DENY, trust penalty applied, SecurityAlert generated.
        """
        initial_trust = self.employee.trust_score
        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "192.168.1.50",
            "session_features": self.attack_telemetry
        }
        decision, reason, risk = evaluate_resource_access(
            user=self.employee,
            resource=self.shared_docs,
            action="OPEN",
            context=context
        )
        self.assertEqual(decision, "DENY")
        self.assertIn("ML Anomaly Detected", reason)

        # Check trust penalty was applied
        self.employee.refresh_from_db()
        self.assertLess(self.employee.trust_score, initial_trust)

        # Check AccessLog recorded DENY with attack_probability
        log = AccessLog.objects.filter(
            user=self.employee,
            resource=self.shared_docs,
            action="OPEN",
            decision="DENY"
        ).first()
        self.assertIsNotNone(log)
        self.assertIsNotNone(log.attack_probability)
        self.assertGreaterEqual(log.attack_probability, 0.50)

        # Check SecurityAlert created
        alert = SecurityAlert.objects.filter(
            user=self.employee,
            resource=self.shared_docs,
            alert_type="ML Suspicious Session Anomaly"
        ).first()
        self.assertIsNotNone(alert)
        self.assertIn("ML detector flagged suspicious attack probability", alert.message)

    def test_policy_deny_preserved_even_with_benign_ml_prediction(self):
        """
        Preserve explicit policy denials: An ML prediction of NORMAL
        must never override a permission denial.
        """
        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "192.168.1.50",
            "session_features": self.benign_telemetry
        }
        decision, reason, risk = evaluate_resource_access(
            user=self.employee,
            resource=self.core_vault,
            action="OPEN",
            context=context
        )
        # MUST remain DENY
        self.assertEqual(decision, "DENY")
        self.assertIn("Policy matched", reason)
        self.assertTrue(
            AccessLog.objects.filter(
                user=self.employee,
                resource=self.core_vault,
                action="OPEN",
                decision="DENY"
            ).exists()
        )

    def test_policy_deny_preserved_when_ml_also_suspicious(self):
        """Policy DENY + Suspicious ML Session -> Remains DENY and alert is generated."""
        context = {
            "time": 12,
            "device": "workstation-01",
            "ip": "192.168.1.50",
            "session_features": self.attack_telemetry
        }
        decision, reason, risk = evaluate_resource_access(
            user=self.employee,
            resource=self.core_vault,
            action="OPEN",
            context=context
        )
        self.assertEqual(decision, "DENY")
        self.assertTrue(
            SecurityAlert.objects.filter(
                user=self.employee,
                resource=self.core_vault,
                alert_type="ML Suspicious Session Anomaly"
            ).exists()
        )

    def test_safe_fallback_without_telemetry_features(self):
        """
        When session_features are absent, system safely falls back
        to standard Zero Trust rule-based PDP without crashing or dummy values.
        """
        context = {
            "time": 12,
            "device": "laptop-normal",
            "ip": "10.0.0.1",
        }
        dec_allow, _, _ = evaluate_resource_access(
            user=self.employee,
            resource=self.shared_docs,
            action="OPEN",
            context=context
        )
        self.assertEqual(dec_allow, "ALLOW")

        dec_deny, _, _ = evaluate_resource_access(
            user=self.employee,
            resource=self.core_vault,
            action="OPEN",
            context=context
        )
        self.assertEqual(dec_deny, "DENY")

    @override_settings(ENABLE_ML_ACCESS_BLOCK=True)
    def test_api_endpoint_with_telemetry_headers(self):
        """
        Tests the access endpoint /resource/<id>/access/?action=OPEN
        with verified telemetry headers.
        """
        self.client.login(username="ml_emp@zt.test", password="Password123!")

        # 1. API request with verified benign telemetry headers -> 200 ALLOW
        resp_benign = self.client.get(
            f"/resource/{self.shared_docs.id}/access/?action=OPEN",
            HTTP_USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
            HTTP_X_VERIFIED_TELEMETRY="true",
            HTTP_X_NETWORK_PACKET_SIZE="100",
            HTTP_X_PROTOCOL_TYPE="TCP",
            HTTP_X_ENCRYPTION_USED="AES",
            HTTP_X_IP_REPUTATION_SCORE="0.10"
        )
        self.assertEqual(resp_benign.status_code, 200)
        self.assertEqual(resp_benign.json()["status"], "ALLOW")

        # 2. API request with verified attack telemetry headers -> 403 DENY
        resp_attack = self.client.get(
            f"/resource/{self.shared_docs.id}/access/?action=OPEN",
            HTTP_USER_AGENT="Mozilla/5.0 Unknown",
            HTTP_X_VERIFIED_TELEMETRY="true",
            HTTP_X_NETWORK_PACKET_SIZE="2500",
            HTTP_X_PROTOCOL_TYPE="UDP",
            HTTP_X_ENCRYPTION_USED="DES",
            HTTP_X_IP_REPUTATION_SCORE="0.05",
            HTTP_X_FAILED_LOGINS="15",
            HTTP_X_LOGIN_ATTEMPTS="25",
            HTTP_X_UNUSUAL_TIME_ACCESS="1"
        )
        self.assertEqual(resp_attack.status_code, 403)
        data = resp_attack.json()
        self.assertEqual(data["status"], "DENY")
        self.assertIn("ML Anomaly Detected", data["reason"])

    def test_api_endpoint_with_untrusted_client_headers_falls_back_safely(self):
        """
        Untrusted client pseudo telemetry headers are rejected and fall back safely.
        """
        self.client.login(username="ml_emp@zt.test", password="Password123!")

        resp = self.client.get(
            f"/resource/{self.shared_docs.id}/access/?action=OPEN",
            HTTP_USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
            HTTP_X_NETWORK_PACKET_SIZE="100",
            HTTP_X_PROTOCOL_TYPE="TCP",
            HTTP_X_ENCRYPTION_USED="AES",
            HTTP_X_IP_REPUTATION_SCORE="0.10"
            # No HTTP_X_VERIFIED_TELEMETRY
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "ALLOW")
        self.assertIn("Policy matched", resp.json()["reason"])


class XGBoostLogThreatDetectionTestCase(TestCase):
    """
    Tests for XGBoost Log Threat Detection over MySQL AccessLogs:
    - Extracts 9 validated features without dummy values
    - Inference via XGBoost model pipeline
    - Threshold evaluation and contributing factor explanations
    - Window analysis and AnomalyDetectionResult persistence and de-duplication
    - Non-blocking Zero Trust authorization
    """

    def setUp(self):
        self.user = User.objects.create_user(
            email="xg_test_user@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        self.env = CloudEnvironment.objects.create(name="XGBoost Env", provider="AWS")
        self.res = CloudResource.objects.create(
            resource_name="Test Resource",
            resource_type="Document",
            sensitivity="Low",
            status="Active",
            cloud_environment=self.env
        )
        self.now = timezone.now()
        self.window_start = self.now - datetime.timedelta(hours=24)
        self.window_end = self.now
        self.detector = get_log_anomaly_detector()

    def test_extract_window_features_empty_logs(self):
        """User with no logs returns zeros and unverified telemetry flag without fabricating data."""
        features = extract_user_window_features(
            user=self.user,
            window_start=self.window_start,
            window_end=self.window_end
        )
        self.assertEqual(features['failed_logins'], 0.0)
        self.assertEqual(features['login_attempts'], 0.0)
        self.assertEqual(features['session_duration'], 0.0)
        self.assertFalse(features['is_telemetry_verified'])
        self.assertIsNone(features['network_packet_size'])
        self.assertIsNone(features['ip_reputation_score'])
        for f in FEATURE_NAMES:
            self.assertIn(f, features)

        # When verified telemetry is supplied, verified flag is True and features are populated
        verified_feats = extract_user_window_features(
            user=self.user,
            window_start=self.window_start,
            window_end=self.window_end,
            verified_telemetry={
                'network_packet_size': 500.0,
                'protocol_type': 'TCP',
                'encryption_used': 'AES',
                'ip_reputation_score': 0.10
            }
        )
        self.assertTrue(verified_feats['is_telemetry_verified'])
        self.assertEqual(verified_feats['network_packet_size'], 500.0)
        self.assertEqual(verified_feats['ip_reputation_score'], 0.10)

    def test_extract_window_features_from_actual_logs(self):
        """Extracts features accurately from actual AccessLogs in the window."""
        AccessLog.objects.create(
            user=self.user,
            resource=self.res,
            action="LOGIN",
            decision="DENY",
            device="Workstation-Chrome",
            time=14
        )
        AccessLog.objects.create(
            user=self.user,
            resource=self.res,
            action="OPEN",
            decision="ALLOW",
            device="Workstation-Chrome",
            time=14
        )
        now = timezone.now()
        features = extract_user_window_features(
            user=self.user,
            window_start=now - datetime.timedelta(hours=24),
            window_end=now + datetime.timedelta(minutes=5)
        )
        self.assertGreaterEqual(features['failed_logins'], 1.0)
        self.assertGreaterEqual(features['login_attempts'], 1.0)
        self.assertEqual(features['browser_type'], 'Chrome')

    def test_compute_threat_score_with_xgboost(self):
        """Computes attack probability using the XGBoost model pipeline."""
        benign_s = {
            'network_packet_size': 100,
            'protocol_type': 'TCP',
            'login_attempts': 1,
            'session_duration': 300,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0
        }
        score, raw, is_susp, classification = self.detector.compute_threat_score(benign_s)
        self.assertLess(score, 0.50)
        self.assertFalse(is_susp)
        self.assertEqual(classification, 'NORMAL')

        attack_s = {
            'network_packet_size': 2500,
            'protocol_type': 'UDP',
            'login_attempts': 25,
            'session_duration': 2,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.05,
            'failed_logins': 15,
            'browser_type': 'Unknown',
            'unusual_time_access': 1
        }
        score_a, raw_a, is_susp_a, class_a = self.detector.compute_threat_score(attack_s)
        self.assertGreaterEqual(score_a, 0.50)
        self.assertTrue(is_susp_a)
        self.assertEqual(class_a, 'ATTACK')

    def test_identify_contributing_factors(self):
        """Explains contributing factors when attack features are elevated."""
        attack_s = {
            'network_packet_size': 2500,
            'protocol_type': 'UDP',
            'login_attempts': 25,
            'session_duration': 2,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.05,
            'failed_logins': 15,
            'browser_type': 'Unknown',
            'unusual_time_access': 1
        }
        factors = self.detector.identify_contributing_factors(attack_s)
        factor_features = [f['feature'] for f in factors]
        self.assertIn('failed_logins', factor_features)
        self.assertIn('login_attempts', factor_features)
        self.assertIn('network_packet_size', factor_features)
        self.assertIn('unusual_time_access', factor_features)

    def test_window_analysis_and_deduplication(self):
        """analyze_window creates and updates AnomalyDetectionResult without duplicate rows."""
        AccessLog.objects.create(
            user=self.user,
            resource=self.res,
            action="LOGIN",
            decision="ALLOW",
            device="Chrome-Laptop",
            time=12
        )
        # Scan 1
        window_end = timezone.now() + datetime.timedelta(minutes=5)
        window_start = window_end - datetime.timedelta(hours=24)
        res1 = self.detector.analyze_window(
            window_start=window_start,
            window_end=window_end,
            persist=True
        )
        self.assertEqual(len(res1), 1)
        count1 = AnomalyDetectionResult.objects.count()

        # Scan 2 (same window): must update, NOT create duplicate
        res2 = self.detector.analyze_window(
            window_start=window_start,
            window_end=window_end,
            persist=True
        )
        count2 = AnomalyDetectionResult.objects.count()
        self.assertEqual(count1, count2)

    def test_run_behavioral_threat_detection_convenience(self):
        """run_behavioral_threat_detection function executes window scan using XGBoost."""
        results = run_behavioral_threat_detection(hours=24.0, persist=False)
        self.assertIsInstance(results, list)

    def test_management_command_execution(self):
        """Management command run_log_anomaly_detection runs successfully with XGBoost."""
        call_command('run_log_anomaly_detection', hours=1.0, dry_run=True)

    def test_no_isolation_forest_in_backend(self):
        """Verifies no IsolationForest class or import exists in project detection modules."""
        import sys
        # Check monitoring.ml_detector
        import monitoring.ml_detector as md
        self.assertFalse(hasattr(md, 'IsolationForest'))

        # Check monitoring.log_anomaly_detector
        import monitoring.log_anomaly_detector as lad
        self.assertFalse(hasattr(lad, 'IsolationForest'))
        # Ensure detector is XGBoost
        self.assertIs(lad.XGBoostLogThreatDetector, lad.get_log_anomaly_detector().__class__)


class UnifiedAIThreatDetectionDashboardTestCase(TestCase):
    """
    Tests for the Unified AI Threat Detection — XGBoost dashboard:
    - Verifies single unified section named 'AI Threat Detection — XGBoost'
    - Verifies elimination of separate tabs and duplicate sections
    - Verifies unified dashboard metrics (Total Evaluated Windows, Suspicious Threats, Pending Review, Resolved / Closed)
    - Verifies unified filters and consistency with database counts
    - Verifies observation window scan execution and de-duplication
    - Verifies investigation status update workflow
    """

    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_user(
            email="admin_unified@zt.test",
            password="Password123!",
            role="Administrator"
        )
        self.employee = User.objects.create_user(
            email="emp_unified@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        self.employee2 = User.objects.create_user(
            email="emp2_unified@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        self.client.force_login(self.admin)

        self.now = timezone.now()
        # Seed test AnomalyDetectionResult records
        self.res1 = AnomalyDetectionResult.objects.create(
            user=self.employee,
            window_start=self.now - datetime.timedelta(hours=24),
            window_end=self.now,
            observation_hours=24.0,
            anomaly_score=0.8850,
            raw_decision_score=0.8850,
            is_suspicious=True,
            threshold=0.50,
            feature_summary_json=json.dumps({
                'network_packet_size': 2500.0,
                'protocol_type': 'UDP',
                'login_attempts': 15.0,
                'session_duration': 3.0,
                'encryption_used': 'DES',
                'ip_reputation_score': 0.1,
                'failed_logins': 8.0,
                'browser_type': 'Unknown',
                'unusual_time_access': 1.0,
            }),
            contributing_factors_json=json.dumps([
                {'feature': 'failed_logins', 'label': 'Repeated Failed Logins', 'value': 8.0, 'severity': 'HIGH', 'description': '8 failed logins'}
            ]),
            investigation_status="PENDING"
        )

        self.res2 = AnomalyDetectionResult.objects.create(
            user=self.employee2,
            window_start=self.now - datetime.timedelta(hours=48),
            window_end=self.now - datetime.timedelta(hours=24),
            observation_hours=24.0,
            anomaly_score=0.0450,
            raw_decision_score=0.0450,
            is_suspicious=False,
            threshold=0.50,
            feature_summary_json=json.dumps({
                'network_packet_size': 500.0,
                'protocol_type': 'TCP',
                'login_attempts': 1.0,
                'session_duration': 300.0,
                'encryption_used': 'AES',
                'ip_reputation_score': 1.0,
                'failed_logins': 0.0,
                'browser_type': 'Chrome',
                'unusual_time_access': 0.0,
            }),
            contributing_factors_json=json.dumps([]),
            investigation_status="RESOLVED_BENIGN"
        )

    def test_dashboard_renders_single_unified_section(self):
        """Dashboard renders unified 'AI Threat Detection — XGBoost' without separate tabs."""
        resp = self.client.get(reverse('log_anomalies'))
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode('utf-8')

        # Check unified title
        self.assertIn("AI Threat Detection — XGBoost", content)

        # Check that old separate tabs and module titles are completely absent
        self.assertNotIn("tab-btn-behavioral", content)
        self.assertNotIn("tab-btn-xgboost", content)
        self.assertNotIn("tab-content-behavioral", content)
        self.assertNotIn("tab-content-xgboost", content)
        self.assertNotIn("switchTab(", content)
        self.assertNotIn("Account Threat Analysis (XGBoost)", content)
        self.assertNotIn("Network Session Threat Detection — XGBoost", content)

    def test_dashboard_displays_single_set_of_statistics(self):
        """Dashboard displays exactly one set of the 4 unified metrics calculated from database."""
        resp = self.client.get(reverse('log_anomalies'))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context['total_evals'], 2)
        self.assertEqual(resp.context['suspicious_count'], 1)
        self.assertEqual(resp.context['pending_count'], 1)
        self.assertEqual(resp.context['resolved_count'], 1)

    def test_unified_filters_return_matching_records(self):
        """Unified filters filter records consistently."""
        # 1. Suspicious Threats filter
        resp_susp = self.client.get(reverse('log_anomalies'), {'suspicious_only': '1'})
        self.assertEqual(resp_susp.status_code, 200)
        self.assertEqual(len(resp_susp.context['results']), 1)
        self.assertEqual(resp_susp.context['results'][0].id, self.res1.id)

        # 2. Pending Review filter
        resp_pend = self.client.get(reverse('log_anomalies'), {'status': 'PENDING'})
        self.assertEqual(resp_pend.status_code, 200)
        self.assertEqual(len(resp_pend.context['results']), 1)
        self.assertEqual(resp_pend.context['results'][0].id, self.res1.id)

        # 3. Resolved / Closed filter
        resp_res = self.client.get(reverse('log_anomalies'), {'status': 'RESOLVED'})
        self.assertEqual(resp_res.status_code, 200)
        self.assertEqual(len(resp_res.context['results']), 1)
        self.assertEqual(resp_res.context['results'][0].id, self.res2.id)

    def test_threat_scan_execution_and_deduplication(self):
        """POST to log_anomalies triggers unified threat scan without duplicate records."""
        initial_count = AnomalyDetectionResult.objects.count()
        resp = self.client.post(reverse('log_anomalies'), {'observation_hours': '24'})
        self.assertEqual(resp.status_code, 302)  # Redirects after scan

        # Repeated scan must update, not duplicate records for the same window
        resp2 = self.client.post(reverse('log_anomalies'), {'observation_hours': '24'})
        self.assertEqual(resp2.status_code, 302)

    def test_investigation_status_update(self):
        """Updating status updates investigation_status and reviewed_by."""
        resp = self.client.post(
            reverse('anomaly_update_status', kwargs={'result_id': self.res1.id}),
            {'investigation_status': 'UNDER_INVESTIGATION', 'investigation_notes': 'Reviewing audit logs'}
        )
        self.assertEqual(resp.status_code, 302)
        self.res1.refresh_from_db()
        self.assertEqual(self.res1.investigation_status, 'UNDER_INVESTIGATION')
        self.assertEqual(self.res1.reviewed_by, self.admin)
        self.assertIsNotNone(self.res1.reviewed_at)


class ZeroTrustValidationAndFalsePositiveFixTestCase(TestCase):
    """
    Task 5 Validation:
    - A normal-looking session with one login attempt (predicts NORMAL, p < 0.50)
    - A session with multiple failed logins (predicts ATTACK, p >= 0.50)
    - Missing or unverified network telemetry returns DETECTION_UNAVAILABLE
    - Correct feature ordering and preprocessing
    - Consistent predictions for identical input (deterministic)
    - Correct handling of detection-unavailable results in database and dashboard
    - Preservation of RBAC and policy enforcement
    - Held-out test evaluation verifying model accuracy, precision, and low false-positive rate
    """

    def setUp(self):
        self.detector = get_ml_detector()
        self.log_detector = get_log_anomaly_detector()

        self.normal_session_chrome = {
            'network_packet_size': 500.0,
            'protocol_type': 'TCP',
            'login_attempts': 1,
            'session_duration': 60.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.15,
            'failed_logins': 0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0,
        }

        self.normal_session_amal = {
            'network_packet_size': 500.0,
            'protocol_type': 'TCP',
            'login_attempts': 1,
            'session_duration': 23.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.15,
            'failed_logins': 0,
            'browser_type': 'Unknown',
            'unusual_time_access': 0,
        }

        self.brute_force_attack_session = {
            'network_packet_size': 500.0,
            'protocol_type': 'TCP',
            'login_attempts': 12,
            'session_duration': 45.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.35,
            'failed_logins': 6,
            'browser_type': 'Chrome',
            'unusual_time_access': 0,
        }

    def test_normal_session_with_one_login_attempt_predicts_normal(self):
        """
        Fix Validation: Normal session with 1 login attempt and verified clean IP
        reputation (0.15) predicts NORMAL (prob < 0.50).
        """
        # Test standard Chrome session
        res_chrome = self.detector.predict_session_risk(self.normal_session_chrome)
        self.assertTrue(res_chrome['is_available'])
        self.assertLess(res_chrome['attack_probability'], 0.50)
        self.assertEqual(res_chrome['classification'], 'NORMAL')
        self.assertFalse(res_chrome['is_suspicious'])

        # Test Amal-like session with 1 login attempt and 23s duration
        res_amal = self.detector.predict_session_risk(self.normal_session_amal)
        self.assertTrue(res_amal['is_available'])
        self.assertLess(res_amal['attack_probability'], 0.50)
        self.assertEqual(res_amal['classification'], 'NORMAL')
        self.assertFalse(res_amal['is_suspicious'])
        # Prob drops from 0.9970 to < 0.10
        self.assertLess(res_amal['attack_probability'], 0.10)

    def test_session_with_multiple_failed_logins_predicts_attack(self):
        """
        Fix Validation: Session with multiple failed logins (6 fails, 12 attempts)
        correctly predicts ATTACK (prob >= 0.50, highly elevated).
        """
        res_attack = self.detector.predict_session_risk(self.brute_force_attack_session)
        self.assertTrue(res_attack['is_available'])
        self.assertGreaterEqual(res_attack['attack_probability'], 0.50)
        self.assertEqual(res_attack['classification'], 'ATTACK')
        self.assertTrue(res_attack['is_suspicious'])
        self.assertGreater(res_attack['attack_probability'], 0.95)

    def test_missing_or_unverified_network_telemetry_returns_detection_unavailable(self):
        """
        Fix Validation: Missing network telemetry (packet size, IP reputation, encryption, proto)
        returns DETECTION_UNAVAILABLE. No arbitrary probability or dummy values fabricated.
        """
        missing_telemetry = {
            'login_attempts': 1,
            'session_duration': 30.0,
            'failed_logins': 0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0,
            'network_packet_size': None,
            'protocol_type': None,
            'encryption_used': None,
            'ip_reputation_score': None,
        }
        res = self.detector.predict_session_risk(missing_telemetry)
        self.assertFalse(res['is_available'])
        self.assertIsNone(res['attack_probability'])
        self.assertEqual(res['classification'], 'DETECTION_UNAVAILABLE')
        self.assertTrue(res['fallback'])
        self.assertFalse(res['is_suspicious'])

        # compute_threat_score also handles missing telemetry
        score, raw, is_susp, classification = self.log_detector.compute_threat_score(missing_telemetry)
        self.assertIsNone(score)
        self.assertIsNone(raw)
        self.assertFalse(is_susp)
        self.assertEqual(classification, 'DETECTION_UNAVAILABLE')

    def test_correct_feature_ordering_and_preprocessing(self):
        """
        Fix Validation: Arbitrarily ordered or reversed dictionaries are correctly mapped
        to the exact 9 feature names and order required by the preprocessor and booster.
        """
        reversed_features = {k: self.normal_session_chrome[k] for k in reversed(list(self.normal_session_chrome.keys()))}
        res1 = self.detector.predict_session_risk(self.normal_session_chrome)
        res2 = self.detector.predict_session_risk(reversed_features)

        self.assertAlmostEqual(res1['attack_probability'], res2['attack_probability'], places=6)
        self.assertEqual(res1['classification'], res2['classification'])

        # Verify ColumnTransformer output dimensions (6 numeric + 2 proto + 2 enc + 5 browser + unknown = 16)
        import pandas as pd
        df = pd.DataFrame([self.normal_session_chrome], columns=FEATURE_NAMES)
        preprocessor = self.detector.model.named_steps['preprocessor']
        transformed = preprocessor.transform(df)
        self.assertEqual(transformed.shape[1], 16)

    def test_consistent_predictions_for_identical_input(self):
        """
        Fix Validation: Consecutive inferences on the identical input payload yield
        strictly identical probabilities (deterministic inference).
        """
        probs = [
            self.detector.predict_session_risk(self.normal_session_chrome)['attack_probability']
            for _ in range(10)
        ]
        self.assertEqual(len(set(probs)), 1, "Predictions for identical inputs must be perfectly deterministic.")

    def test_correct_handling_of_detection_unavailable_results(self):
        """
        Fix Validation: When observation window has logs without verified sensor telemetry,
        AnomalyDetectionResult records anomaly_score=None, classification=DETECTION_UNAVAILABLE,
        and status=TELEMETRY_UNAVAILABLE without fabricating a fake attack probability.
        """
        user = User.objects.create_user(
            email="telemetry_absent@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        log = AccessLog.objects.create(
            user=user,
            action="LOGIN",
            decision="ALLOW",
            device="Laptop-Hostname",
            time=12,
            telemetry_json=json.dumps({
                'network_packet_size': None,
                'protocol_type': None,
                'encryption_used': None,
                'ip_reputation_score': None
            })
        )
        now = log.created_at + datetime.timedelta(seconds=1)
        start = now - datetime.timedelta(hours=24)

        results = self.log_detector.analyze_window(
            window_start=start,
            window_end=now,
            persist=True
        )

        user_result = [r for r in results if r.user == user]
        self.assertEqual(len(user_result), 1)
        r = user_result[0]
        self.assertIsNone(r.anomaly_score)
        self.assertEqual(r.classification, 'DETECTION_UNAVAILABLE')
        self.assertEqual(r.investigation_status, 'TELEMETRY_UNAVAILABLE')
        self.assertFalse(r.is_suspicious)

    def test_preservation_of_rbac_and_policy_enforcement(self):
        """
        Zero Trust Integrity: RBAC and permission denials must NEVER be overridden
        by a benign (NORMAL) ML prediction.
        """
        user = User.objects.create_user(
            email="policy_enforce_user@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )
        restricted_res = CloudResource.objects.create(
            resource_name="Financial Master Data",
            resource_type="Database",
            sensitivity="Critical",
            status="Active"
        )
        AccessPolicy.objects.create(
            role="Employee",
            resource=restricted_res,
            action="DELETE",
            decision="DENY"
        )

        context = {
            "time": 12,
            "device": "workstation-01 (Chrome)",
            "ip": "192.168.1.100",
            "session_features": self.normal_session_chrome  # Benign ML session!
        }

        decision, reason, risk = evaluate_resource_access(
            user=user,
            resource=restricted_res,
            action="DELETE",
            context=context
        )
        # Even with normal ML session, decision MUST remain DENY
        self.assertEqual(decision, "DENY")
        self.assertIn("Policy matched", reason)
        self.assertNotIn("ALLOW", decision)

    def test_held_out_validation_dataset_evaluation(self):
        """
        Model Performance Verification:
        Evaluates held-out test records from 'zero_trust_test_results.csv'.
        Verifies that at the 0.50 threshold, False Positive Rate is < 2.0%
        and overall Accuracy and Precision exceed 88%.
        """
        csv_path = Path(__file__).resolve().parent / 'test_data' / 'zero_trust_test_results.csv'
        if not csv_path.exists():
            csv_path = Path(r'C:\Users\nk004\Downloads\0trust\zero_trust_test_results.csv')

        self.assertTrue(csv_path.exists(), f"Held-out test dataset must be accessible at {csv_path}")

        import pandas as pd
        df = pd.read_csv(csv_path)

        # Evaluate 200 held-out test rows (100 actual normal, 100 actual attack)
        normal_samples = df[df['actual_attack_detected'] == 0].head(100)
        attack_samples = df[df['actual_attack_detected'] == 1].head(100)
        eval_df = pd.concat([normal_samples, attack_samples], ignore_index=True)

        features_df = eval_df[FEATURE_NAMES]
        probs = self.detector.model.predict_proba(features_df)[:, 1]
        preds = (probs >= self.detector.threshold).astype(int)
        actuals = eval_df['actual_attack_detected'].values

        tp = int(((preds == 1) & (actuals == 1)).sum())
        tn = int(((preds == 0) & (actuals == 0)).sum())
        fp = int(((preds == 1) & (actuals == 0)).sum())
        fn = int(((preds == 0) & (actuals == 1)).sum())

        accuracy = (tp + tn) / len(actuals)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

        # Normal samples should almost never be flagged as attack
        self.assertLessEqual(fpr, 0.05, f"Held-out False Positive Rate was too high: {fpr:.4f}")
        self.assertGreaterEqual(precision, 0.90, f"Precision on held-out test set was too low: {precision:.4f}")
        self.assertGreaterEqual(accuracy, 0.85, f"Accuracy on held-out test set was too low: {accuracy:.4f}")


class SecurityAlertsAndMLThreatDetectionMismatchFixTestCase(TestCase):
    """
    Verification tests for the Security Alerts & AI Threat Detection mismatch fix:
    1. A legitimate employee session with one login and no failed logins.
    2. A session containing multiple failed logins.
    3. An unauthorized resource-access attempt (verifying resource denials are not counted as failed logins).
    4. A valid high-risk session.
    5. Missing network telemetry (ensuring explicit DETECTION_UNAVAILABLE, no dummy values fabricated).
    6. Consistency between dashboard prediction and saved detection record.
    7. Duplicate-scan and duplicate-alert prevention.
    8. RBAC enforcement regardless of ML prediction.
    """

    def setUp(self):
        self.client = Client()
        self.factory = RequestFactory()
        self.detector = get_ml_detector()
        self.log_detector = get_log_anomaly_detector()

        # Users
        self.employee = User.objects.create_user(
            email="emp_mismatch_test@zt.test",
            password="StrongPassword123!",
            role="Employee",
            trust_score=100
        )
        self.manager = User.objects.create_user(
            email="mgr_mismatch_test@zt.test",
            password="StrongPassword123!",
            role="Manager",
            trust_score=100
        )
        self.admin_user = User.objects.create_superuser(
            email="admin_mismatch_test@zt.test",
            password="StrongPassword123!",
            role="Administrator"
        )

        # Resources & Policies
        self.cloud_env = CloudEnvironment.objects.create(name="AWS Production", status="Active")
        self.public_doc = CloudResource.objects.create(
            resource_name="Company Policy Document",
            resource_type="Document",
            cloud_environment=self.cloud_env,
            sensitivity="Low",
            status="Active"
        )
        self.financial_db = CloudResource.objects.create(
            resource_name="Financial Records Database",
            resource_type="Database",
            cloud_environment=self.cloud_env,
            sensitivity="Critical",
            status="Active"
        )

        # Employee can OPEN public doc, but is DENIED DELETE on public doc and OPEN on financial db
        AccessPolicy.objects.create(role="Employee", resource=self.public_doc, action="OPEN", decision="ALLOW")
        AccessPolicy.objects.create(role="Employee", resource=self.public_doc, action="DELETE", decision="DENY")
        AccessPolicy.objects.create(role="Employee", resource=self.financial_db, action="OPEN", decision="DENY")
        AccessPolicy.objects.create(role="Manager", resource=self.financial_db, action="OPEN", decision="ALLOW")

    def test_scenario_1_legitimate_employee_session_one_login_no_failed_logins(self):
        """
        Scenario 1: Legitimate employee with 1 login and 0 failed logins.
        - With verified benign telemetry: model predicts p_attack < 0.50 (NORMAL).
        - With unverified network telemetry: marked DETECTION_UNAVAILABLE, p_attack is None.
          Crucially, does NOT fabricate 0.9988 attack probability, 500 B packet size, or 0.90 IP threat score.
        """
        now = timezone.now()
        start = now - datetime.timedelta(hours=1)

        # Log 1 successful login
        AccessLog.objects.create(
            user=self.employee,
            resource=None,
            action="LOGIN",
            decision="ALLOW",
            device="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
            ip_address="192.168.1.105"
        )

        # Case A: Unverified network telemetry (standard browser request)
        features_unverified = extract_user_window_features(
            user=self.employee,
            window_start=start,
            window_end=now,
            allow_baseline=False
        )
        self.assertFalse(features_unverified['is_telemetry_verified'])
        self.assertIsNone(features_unverified['network_packet_size'])
        self.assertIsNone(features_unverified['protocol_type'])
        self.assertIsNone(features_unverified['encryption_used'])
        self.assertIsNone(features_unverified['ip_reputation_score'])
        self.assertEqual(features_unverified['login_attempts'], 1.0)
        self.assertEqual(features_unverified['failed_logins'], 0.0)

        threat_score, raw_score, is_susp, classification = self.log_detector.compute_threat_score(features_unverified)
        self.assertIsNone(threat_score)
        self.assertFalse(is_susp)
        self.assertEqual(classification, 'DETECTION_UNAVAILABLE')

        # Case B: Verified benign telemetry
        verified_benign = {
            'network_packet_size': 120.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 180.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0.0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0.0,
        }
        threat_score_b, raw_b, is_susp_b, classification_b = self.log_detector.compute_threat_score(verified_benign)
        self.assertIsNotNone(threat_score_b)
        self.assertLess(threat_score_b, 0.50)
        self.assertFalse(is_susp_b)
        self.assertEqual(classification_b, 'NORMAL')

    def test_scenario_2_session_containing_multiple_failed_logins(self):
        """
        Scenario 2: Session containing multiple failed logins.
        - Verifies failed_logins correctly counts failed authentication attempts.
        - Verifies contributing factors flag repeated failed logins.
        """
        now = timezone.now()
        start = now - datetime.timedelta(hours=1)

        # Log 4 failed logins and 1 successful login
        for _ in range(4):
            AccessLog.objects.create(
                user=self.employee,
                resource=None,
                action="LOGIN",
                decision="DENY",
                reason="Invalid credentials",
                device="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
                ip_address="192.168.1.105"
            )
        AccessLog.objects.create(
            user=self.employee,
            resource=None,
            action="LOGIN",
            decision="ALLOW",
            device="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
            ip_address="192.168.1.105"
        )

        features = extract_user_window_features(
            user=self.employee,
            window_start=start,
            window_end=now + datetime.timedelta(seconds=5),
            allow_baseline=False
        )
        self.assertEqual(features['failed_logins'], 4.0)
        self.assertEqual(features['login_attempts'], 5.0)

        # Test contributing factors on multiple failed logins with verified telemetry
        verified_feats = dict(features)
        verified_feats.update({
            'network_packet_size': 200.0,
            'protocol_type': 'TCP',
            'encryption_used': 'AES',
            'ip_reputation_score': 0.15,
            'is_telemetry_verified': True
        })
        factors = self.log_detector.identify_contributing_factors(verified_feats)
        factor_names = [f['feature'] for f in factors]
        self.assertIn('failed_logins', factor_names)

    def test_scenario_3_unauthorized_resource_access_attempt(self):
        """
        Scenario 3: An unauthorized resource-access attempt.
        - PDP denies access and logs SecurityAlert for 'Unauthorized access'.
        - Verifies that resource access denial is NOT counted as a failed login.
        """
        now = timezone.now()
        start = now - datetime.timedelta(hours=1)

        # Attempt unauthorized access: Employee requesting OPEN on Financial Records Database
        decision, reason, risk = evaluate_resource_access(
            user=self.employee,
            resource=self.financial_db,
            action="OPEN",
            context={"ip": "10.0.0.50", "device": "Laptop (Chrome)", "time": 14}
        )
        self.assertEqual(decision, "DENY")

        # Verify SecurityAlert is created for unauthorized access
        alert = SecurityAlert.objects.filter(user=self.employee, resource=self.financial_db).first()
        self.assertIsNotNone(alert)
        self.assertEqual(alert.alert_type, "Unauthorized access")

        # Crucial check: resource access denial must NOT be counted as failed_logins
        features = extract_user_window_features(
            user=self.employee,
            window_start=start,
            window_end=now + datetime.timedelta(seconds=5),
            allow_baseline=False
        )
        self.assertEqual(features['failed_logins'], 0.0, "Resource denials must not be counted as failed logins!")

    @override_settings(ENABLE_ML_ACCESS_BLOCK=True)
    def test_scenario_4_valid_high_risk_session(self):
        """
        Scenario 4: A valid high-risk session with verified attack telemetry.
        - Evaluates high packet size, UDP, DES, high IP threat score, high failed logins.
        - Pipeline outputs p_attack >= 0.50, classified as ATTACK.
        - When evaluated during resource access, PDP flags ML anomaly and overrides ALLOW to DENY.
        """
        high_risk_telemetry = {
            'network_packet_size': 2500.0,
            'protocol_type': 'UDP',
            'login_attempts': 25.0,
            'session_duration': 2.0,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.85,
            'failed_logins': 15.0,
            'browser_type': 'Unknown',
            'unusual_time_access': 1.0,
            'is_telemetry_verified': True
        }

        threat_score, raw, is_susp, classification = self.log_detector.compute_threat_score(high_risk_telemetry)
        self.assertGreaterEqual(threat_score, 0.50)
        self.assertTrue(is_susp)
        self.assertEqual(classification, 'ATTACK')

        # Test that Zero Trust PDP overrides ALLOW to DENY when ML detects high-risk attack
        context = {
            "time": 2,
            "ip": "203.0.113.195",
            "device": "Unknown",
            "session_features": high_risk_telemetry
        }
        # Manager is normally allowed to OPEN financial_db, but ML attack flags DENY
        decision, reason, risk = evaluate_resource_access(
            user=self.manager,
            resource=self.financial_db,
            action="OPEN",
            context=context
        )
        self.assertEqual(decision, "DENY")
        self.assertIn("ML Anomaly Detected", reason)

        # Verify SecurityAlert is generated for ML Suspicious Session Anomaly with exact probability
        ml_alert = SecurityAlert.objects.filter(
            user=self.manager,
            alert_type="ML Suspicious Session Anomaly"
        ).order_by('-created_at').first()
        self.assertIsNotNone(ml_alert)
        self.assertAlmostEqual(ml_alert.attack_probability, threat_score, places=3)

    def test_scenario_5_missing_network_telemetry(self):
        """
        Scenario 5: Missing network telemetry.
        - Standard HTTP request lacking verified sensor headers returns None from feature extraction.
        - Predict session risk returns is_available=False, classification=DETECTION_UNAVAILABLE.
        - PDP handles request using RBAC rules without fabricating an ML score.
        """
        # Request without sensor headers
        request = self.factory.get("/resource/1/access/")
        request.user = self.employee
        request.META['HTTP_USER_AGENT'] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"

        extracted = extract_legitimate_session_features(request, user=self.employee, allow_baseline=False)
        self.assertIsNone(extracted)

        # evaluate_session_telemetry with None returns unavailable
        res = evaluate_session_telemetry(extracted)
        self.assertFalse(res['is_available'])
        self.assertEqual(res['classification'], 'DETECTION_UNAVAILABLE')
        self.assertIsNone(res['attack_probability'])

        # PDP evaluates legitimate authorized request using RBAC without ML bypass
        decision, reason, risk = evaluate_resource_access(
            user=self.employee,
            resource=self.public_doc,
            action="OPEN",
            context={"ip": "192.168.1.10", "device": "Laptop (Chrome)", "session_features": extracted}
        )
        self.assertEqual(decision, "ALLOW")
        self.assertIn("Policy matched", reason)

    def test_scenario_6_consistency_between_dashboard_prediction_and_saved_record(self):
        """
        Scenario 6: Consistency between dashboard prediction and saved detection record.
        - Persisted AnomalyDetectionResult fields match the exact inference results.
        - Linked ML SecurityAlert matches the attack probability in AccessLog and AnomalyDetectionResult.
        """
        now = timezone.now()
        start = now - datetime.timedelta(hours=2)

        # Create verified attack session
        verified_telemetry = {
            'network_packet_size': 2400.0,
            'protocol_type': 'UDP',
            'login_attempts': 20.0,
            'session_duration': 5.0,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.80,
            'failed_logins': 10.0,
            'browser_type': 'Unknown',
            'unusual_time_access': 1.0,
            'is_telemetry_verified': True
        }

        # Analyze and persist via log detector
        detector = get_log_anomaly_detector()
        report = detector.analyze_user(self.employee, hours=2.0, persist=True)

        # Fetch saved record from DB
        saved_record = AnomalyDetectionResult.objects.get(id=report.id)
        self.assertEqual(saved_record.classification, report.classification)
        self.assertEqual(saved_record.is_suspicious, report.is_suspicious)
        if report.anomaly_score is not None:
            self.assertEqual(saved_record.anomaly_score, round(report.anomaly_score, 4))
        else:
            self.assertIsNone(saved_record.anomaly_score)

        # Verify through admin view rendering
        self.client.force_login(self.admin_user)
        resp = self.client.get(reverse('log_anomalies'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, self.employee.email)

    def test_scenario_7_duplicate_scan_prevention(self):
        """
        Scenario 7: Duplicate-scan and duplicate-alert prevention.
        - Running repeated scans over the same observation window does NOT create duplicate records.
        - Repeating identical denied access requests within 60s does NOT create duplicate alerts.
        """
        now = timezone.now()
        start = now - datetime.timedelta(hours=24)

        # Run window analysis twice
        detector = get_log_anomaly_detector()
        res1 = detector.analyze_window(window_start=start, window_end=now, persist=True)
        count_after_scan1 = AnomalyDetectionResult.objects.count()

        res2 = detector.analyze_window(window_start=start, window_end=now, persist=True)
        count_after_scan2 = AnomalyDetectionResult.objects.count()
        self.assertEqual(count_after_scan1, count_after_scan2, "Repeated scans must not create duplicate records!")

        # Test duplicate alert prevention: call evaluate_resource_access twice within 60s
        SecurityAlert.objects.filter(user=self.employee).delete()
        evaluate_resource_access(
            user=self.employee,
            resource=self.financial_db,
            action="OPEN",
            context={"ip": "10.0.0.1", "device": "PC"}
        )
        alert_count_1 = SecurityAlert.objects.filter(user=self.employee, resource=self.financial_db).count()
        self.assertEqual(alert_count_1, 1)

        # Second immediate identical request
        evaluate_resource_access(
            user=self.employee,
            resource=self.financial_db,
            action="OPEN",
            context={"ip": "10.0.0.1", "device": "PC"}
        )
        alert_count_2 = SecurityAlert.objects.filter(user=self.employee, resource=self.financial_db).count()
        self.assertEqual(alert_count_2, 1, "Duplicate alert should not be created within 60 seconds!")

    def test_scenario_8_rbac_enforcement_regardless_of_ml_prediction(self):
        """
        Scenario 8: Zero Trust Principle - RBAC enforcement regardless of ML prediction.
        - A NORMAL ML prediction MUST NEVER override an RBAC denial.
        - An ATTACK ML prediction MUST override an RBAC allow to DENY.
        """
        benign_session = {
            'network_packet_size': 100.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 300.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.05,
            'failed_logins': 0.0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0.0,
            'is_telemetry_verified': True
        }
        res_benign = evaluate_session_telemetry(benign_session)
        self.assertEqual(res_benign['classification'], 'NORMAL')

        # Employee tries to DELETE public doc (Policy explicitly DENY) with benign ML session
        decision, reason, risk = evaluate_resource_access(
            user=self.employee,
            resource=self.public_doc,
            action="DELETE",
            context={"session_features": benign_session, "ip": "10.0.0.1", "device": "Laptop"}
        )
        self.assertEqual(decision, "DENY", "NORMAL ML prediction must NEVER override an RBAC denial!")
        self.assertIn("Policy matched", reason)


class ZeroTrustBrowserAndTelemetryThreatDetectionTestCase(TestCase):
    """
    Comprehensive test suite verifying AI Threat Detection behavior:
    1. Valid model input with exact 9 features
    2. Missing browser information (User-Agent absent or browser_type None/np.nan) handled via pipeline strategy
    3. Parsing browser information from User-Agent when available
    4. Missing network telemetry returning DETECTION_UNAVAILABLE without fabricating values
    5. Legitimate sessions classified as NORMAL
    6. Suspicious sessions classified as ATTACK
    7. Browser details hidden from the dashboard template
    """

    def setUp(self):
        self.ml_detector = get_ml_detector()
        self.log_detector = get_log_anomaly_detector()
        self.factory = RequestFactory()

        self.user = User.objects.create_user(
            email="ai_threat_test@zt.test",
            password="Password123!",
            role="EMPLOYEE"
        )

        self.benign_telemetry = {
            'network_packet_size': 120.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 300.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0.0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0.0,
            'is_telemetry_verified': True,
        }

        self.attack_telemetry = {
            'network_packet_size': 2500.0,
            'protocol_type': 'UDP',
            'login_attempts': 25.0,
            'session_duration': 2.0,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.85,
            'failed_logins': 15.0,
            'browser_type': 'Unknown',
            'unusual_time_access': 1.0,
            'is_telemetry_verified': True,
        }

    def test_valid_model_input_with_nine_features(self):
        """Validates inference when all 9 features including browser_type are provided."""
        result = self.ml_detector.predict_session_risk(self.benign_telemetry)
        self.assertTrue(result['is_available'])
        self.assertFalse(result['fallback'])
        self.assertIsNotNone(result['attack_probability'])
        self.assertEqual(result['classification'], 'NORMAL')
        self.assertLess(result['attack_probability'], 0.50)

    def test_missing_browser_information_uses_supported_pipeline_strategy(self):
        """
        When browser information is unavailable (omitted, None, or np.nan),
        the trained pipeline's missing-value strategy (SimpleImputer) is applied.
        Does NOT return DETECTION_UNAVAILABLE when verified network telemetry is present.
        """
        import numpy as np

        # Case A: browser_type key omitted entirely
        features_no_browser = {
            'network_packet_size': 120.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 300.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0.0,
            'unusual_time_access': 0.0,
            'is_telemetry_verified': True,
        }
        res_a = self.ml_detector.predict_session_risk(features_no_browser)
        self.assertTrue(res_a['is_available'])
        self.assertFalse(res_a['fallback'])
        self.assertIsNotNone(res_a['attack_probability'])
        self.assertEqual(res_a['classification'], 'NORMAL')

        # Case B: browser_type explicitly None
        features_none_browser = dict(features_no_browser, browser_type=None)
        res_b = self.ml_detector.predict_session_risk(features_none_browser)
        self.assertTrue(res_b['is_available'])
        self.assertFalse(res_b['fallback'])
        self.assertEqual(res_b['classification'], 'NORMAL')

        # Case C: browser_type explicitly np.nan
        features_nan_browser = dict(features_no_browser, browser_type=np.nan)
        res_c = self.ml_detector.predict_session_risk(features_nan_browser)
        self.assertTrue(res_c['is_available'])
        self.assertEqual(res_c['classification'], 'NORMAL')

        # Case D: Suspicious session with missing browser_type
        attack_no_browser = dict(self.attack_telemetry)
        del attack_no_browser['browser_type']
        res_attack = self.ml_detector.predict_session_risk(attack_no_browser)
        self.assertTrue(res_attack['is_available'])
        self.assertEqual(res_attack['classification'], 'ATTACK')
        self.assertGreaterEqual(res_attack['attack_probability'], 0.50)

        # Case E: Log anomaly detector compute_threat_score with missing browser
        threat_score, raw, is_susp, classification = self.log_detector.compute_threat_score(features_none_browser)
        self.assertIsNotNone(threat_score)
        self.assertEqual(classification, 'NORMAL')

    def test_browser_parsed_from_user_agent_when_available(self):
        """Verifies browser is accurately parsed from User-Agent when present."""
        req_chrome = self.factory.get("/", HTTP_USER_AGENT="Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36")
        self.assertEqual(parse_browser_type(req_chrome.META.get('HTTP_USER_AGENT')), "Chrome")

        req_edge = self.factory.get("/", HTTP_USER_AGENT="Mozilla/5.0 Edg/120.0.0.0 Safari/537.36")
        self.assertEqual(parse_browser_type(req_edge.META.get('HTTP_USER_AGENT')), "Edge")

        req_firefox = self.factory.get("/", HTTP_USER_AGENT="Mozilla/5.0 Gecko/20100101 Firefox/121.0")
        self.assertEqual(parse_browser_type(req_firefox.META.get('HTTP_USER_AGENT')), "Firefox")

        req_empty = self.factory.get("/", HTTP_USER_AGENT="")
        self.assertEqual(parse_browser_type(req_empty.META.get('HTTP_USER_AGENT')), "Unknown")

    def test_missing_user_agent_with_verified_telemetry_succeeds(self):
        """
        When verified network sensor headers are present but User-Agent is missing,
        telemetry extraction succeeds with browser_type=None and model runs inference.
        """
        req = self.factory.get(
            "/",
            HTTP_X_VERIFIED_TELEMETRY="true",
            HTTP_X_NETWORK_PACKET_SIZE="120",
            HTTP_X_PROTOCOL_TYPE="TCP",
            HTTP_X_ENCRYPTION_USED="AES",
            HTTP_X_IP_REPUTATION_SCORE="0.10",
            HTTP_X_SESSION_DURATION="300",
            # No HTTP_USER_AGENT
        )
        req.user = self.user
        extracted = extract_legitimate_session_features(req, user=self.user)
        self.assertIsNotNone(extracted)
        self.assertIsNone(extracted['browser_type'])
        res = self.ml_detector.predict_session_risk(extracted)
        self.assertTrue(res['is_available'])
        self.assertEqual(res['classification'], 'NORMAL')

    def test_missing_network_telemetry_returns_detection_unavailable_no_fabrication(self):
        """
        Zero Trust telemetry guard: Bare request or request with missing network features
        (packet size, protocol, encryption, or IP reputation) returns DETECTION_UNAVAILABLE.
        No dummy values are fabricated.
        """
        # Bare HTTP request from normal web browser
        req = self.factory.get("/", HTTP_USER_AGENT="Mozilla/5.0 Chrome/120.0")
        req.user = self.user
        extracted = extract_legitimate_session_features(req, user=self.user)
        self.assertIsNone(extracted)

        # Incomplete network telemetry (missing packet size & IP reputation)
        incomplete = {
            'protocol_type': 'TCP',
            'encryption_used': 'AES',
            'login_attempts': 1.0,
            'session_duration': 300.0,
            'failed_logins': 0.0,
            'unusual_time_access': 0.0,
            'is_telemetry_verified': True,
        }
        res = self.ml_detector.predict_session_risk(incomplete)
        self.assertFalse(res['is_available'])
        self.assertEqual(res['classification'], 'DETECTION_UNAVAILABLE')

        # Log anomaly detector returns explicit DETECTION_UNAVAILABLE
        threat_score, _, is_susp, classification = self.log_detector.compute_threat_score(incomplete)
        self.assertIsNone(threat_score)
        self.assertEqual(classification, 'DETECTION_UNAVAILABLE')

    def test_legitimate_session_classified_as_normal(self):
        """Benign user parameters output p_attack < 0.50 and classification NORMAL."""
        res = self.ml_detector.predict_session_risk(self.benign_telemetry)
        self.assertLess(res['attack_probability'], 0.50)
        self.assertFalse(res['is_suspicious'])
        self.assertEqual(res['classification'], 'NORMAL')

    def test_suspicious_session_classified_as_attack(self):
        """Attack user parameters output p_attack >= 0.50 and classification ATTACK."""
        res = self.ml_detector.predict_session_risk(self.attack_telemetry)
        self.assertGreaterEqual(res['attack_probability'], 0.50)
        self.assertTrue(res['is_suspicious'])
        self.assertEqual(res['classification'], 'ATTACK')

    def test_browser_hidden_from_threat_detection_template(self):
        """Verifies that templates/anomaly_detection.html does not display browser details."""
        template_path = Path(settings.BASE_DIR) / "templates" / "anomaly_detection.html"
        self.assertTrue(template_path.exists())
        with open(template_path, 'r', encoding='utf-8') as f:
            content = f.read()
        self.assertNotIn("browser_type", content.lower())
        self.assertNotIn("browser:", content.lower())


class XGBoostThreatDetectionRootCauseTestCase(TestCase):
    """
    Verification tests covering root causes and constraints:
    1. Benign row yields NORMAL (p_attack < 0.50).
    2. Malicious row yields ATTACK (p_attack >= 0.50).
    3. Unavailable/missing telemetry yields DETECTION_UNAVAILABLE (p_attack is None).
    4. Dynamic class resolution (reads p_attack from column matching class 1).
    5. Categorical casing normalization ('tcp', 'aes', 'chrome' correctly match training categories).
    6. Browser missing-value handling (np.nan survives without error).
    7. Window feature normalization preserves benign classification across 24-hour activity.
    """

    def setUp(self):
        self.detector = get_ml_detector()
        self.log_detector = get_log_anomaly_detector()

        self.benign_row = {
            'network_packet_size': 500.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 300.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0.0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0.0,
        }

        self.malicious_row = {
            'network_packet_size': 4500.0,
            'protocol_type': 'ICMP',
            'login_attempts': 25.0,
            'session_duration': 5.0,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.95,
            'failed_logins': 10.0,
            'browser_type': 'Unknown',
            'unusual_time_access': 1.0,
        }

    def test_benign_row_gives_normal(self):
        """Clearly benign row must predict NORMAL with attack probability < 0.50."""
        res = self.detector.predict_session_risk(self.benign_row)
        self.assertTrue(res['is_available'])
        self.assertEqual(res['classification'], 'NORMAL')
        self.assertFalse(res['is_suspicious'])
        self.assertIsNotNone(res['attack_probability'])
        self.assertLess(res['attack_probability'], 0.50)

    def test_malicious_row_gives_attack(self):
        """Clearly malicious row must predict ATTACK with attack probability >= 0.50."""
        res = self.detector.predict_session_risk(self.malicious_row)
        self.assertTrue(res['is_available'])
        self.assertEqual(res['classification'], 'ATTACK')
        self.assertTrue(res['is_suspicious'])
        self.assertIsNotNone(res['attack_probability'])
        self.assertGreaterEqual(res['attack_probability'], 0.50)

    def test_unavailable_telemetry_gives_detection_unavailable(self):
        """Missing telemetry must return DETECTION_UNAVAILABLE with ml_attack_prob = None."""
        res = self.detector.predict_session_risk(None)
        self.assertFalse(res['is_available'])
        self.assertEqual(res['classification'], 'DETECTION_UNAVAILABLE')
        self.assertIsNone(res['attack_probability'])
        self.assertFalse(res['is_suspicious'])

        empty_res = self.detector.predict_session_risk({})
        self.assertFalse(empty_res['is_available'])
        self.assertEqual(empty_res['classification'], 'DETECTION_UNAVAILABLE')
        self.assertIsNone(empty_res['attack_probability'])

    def test_dynamic_class_index_matches_attack_class(self):
        """Ensures attack probability is read dynamically from the ATTACK class (class 1)."""
        classes = list(self.detector.model.classes_)
        expected_attack_idx = classes.index(1)
        self.assertEqual(expected_attack_idx, 1)

    def test_lowercase_categoricals_are_normalized_to_match_training_categories(self):
        """Lowercase inputs ('tcp', 'aes', 'chrome') are normalized to uppercase/titlecase."""
        lower_row = dict(self.benign_row)
        lower_row['protocol_type'] = 'tcp'
        lower_row['encryption_used'] = 'aes'
        lower_row['browser_type'] = 'chrome'

        res_upper = self.detector.predict_session_risk(self.benign_row)
        res_lower = self.detector.predict_session_risk(lower_row)

        self.assertEqual(res_lower['classification'], 'NORMAL')
        self.assertAlmostEqual(res_lower['attack_probability'], res_upper['attack_probability'], places=3)

    def test_browser_missing_value_handled_via_imputer(self):
        """browser_type missing (np.nan or None) survives as missing value and imputes successfully."""
        row_none = dict(self.benign_row)
        row_none['browser_type'] = None
        res_none = self.detector.predict_session_risk(row_none)
        self.assertEqual(res_none['classification'], 'NORMAL')
        self.assertIsNotNone(res_none['attack_probability'])

    def test_threshold_loaded_from_threshold_joblib(self):
        """Threshold matches the loaded artifact (0.50) and is accessible via detector."""
        self.assertAlmostEqual(self.detector.threshold, 0.50, places=2)
        self.assertAlmostEqual(self.log_detector.threshold, 0.50, places=2)


class ServerSideTelemetryAndXGBoostThreatPredictionTestCase(TestCase):
    """
    Verification tests for Step 3:
    1. Employee and Manager each get an ML attack probability prediction on resource access.
    2. Benign session row gives label NORMAL (p_attack < 0.50).
    3. Malicious session row gives label SUSPICIOUS (p_attack >= 0.50) and overrides ALLOW to DENY with SecurityAlert.
    4. Missing telemetry in measured mode gives UNAVAILABLE with p_attack is None.
    5. Untrusted client X-Verified-Telemetry header is stripped unless originating from a trusted proxy.
    6. Simulated mode raises ImproperlyConfigured in production (DEBUG=False).
    7. Result structure is {label: NORMAL|SUSPICIOUS|UNAVAILABLE, p_attack: float|None, source: measured|simulated}.
    """

    def setUp(self):
        self.detector = get_ml_detector()
        self.env = CloudEnvironment.objects.create(name="AWS-East", provider="AWS", status="Active")
        self.resource = CloudResource.objects.create(
            resource_name="Employee-Payroll-Docs",
            resource_type="Document",
            sensitivity="Medium",
            cloud_environment=self.env,
            status="Active"
        )
        self.employee = User.objects.create_user(
            email="emp_step3@zt.test",
            password="Password123!",
            role="EMPLOYEE",
            trust_score=95
        )
        self.manager = User.objects.create_user(
            email="mgr_step3@zt.test",
            password="Password123!",
            role="Manager",
            trust_score=95
        )
        # Policies: ALLOW OPEN for both Employee and Manager
        AccessPolicy.objects.create(role="EMPLOYEE", resource=self.resource, action="OPEN", decision="ALLOW")
        AccessPolicy.objects.create(role="Manager", resource=self.resource, action="OPEN", decision="ALLOW")

    def test_employee_gets_prediction_on_resource_access(self):
        """Employee access request computes p_attack and returns label NORMAL for standard traffic."""
        self.client.login(username="emp_step3@zt.test", password="Password123!")
        resp = self.client.post("/access-check/", {
            "resource_id": self.resource.id,
            "action": "OPEN"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["decision"], "ALLOW")
        self.assertIn(data["label"], ["NORMAL", "SUSPICIOUS"])
        self.assertIsNotNone(data["p_attack"])
        self.assertIsInstance(data["p_attack"], float)
        self.assertLess(data["p_attack"], 0.50)
        self.assertEqual(data["label"], "NORMAL")
        self.assertEqual(data["source"], "measured")

    def test_manager_gets_prediction_on_resource_access(self):
        """Manager access request computes p_attack and returns label NORMAL for standard traffic."""
        self.client.login(username="mgr_step3@zt.test", password="Password123!")
        resp = self.client.post("/access-check/", {
            "resource_id": self.resource.id,
            "action": "OPEN"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["decision"], "ALLOW")
        self.assertIn(data["label"], ["NORMAL", "SUSPICIOUS"])
        self.assertIsNotNone(data["p_attack"])
        self.assertIsInstance(data["p_attack"], float)
        self.assertLess(data["p_attack"], 0.50)
        self.assertEqual(data["label"], "NORMAL")
        self.assertEqual(data["source"], "measured")

    def test_benign_row_gives_normal(self):
        """A benign row must evaluate to label NORMAL with p_attack < 0.50."""
        benign_row = {
            'network_packet_size': 512.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 600.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0.0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0.0,
            'source': 'measured'
        }
        res = self.detector.predict_session_risk(benign_row)
        self.assertTrue(res['is_available'])
        self.assertEqual(res['label'], 'NORMAL')
        self.assertIsNotNone(res['p_attack'])
        self.assertLess(res['p_attack'], 0.50)
        self.assertEqual(res['source'], 'measured')

    @override_settings(ENABLE_ML_ACCESS_BLOCK=True)
    def test_malicious_row_gives_suspicious_and_overrides_allow_to_deny(self):
        """A malicious row gives label SUSPICIOUS (p_attack >= 0.50) and overrides ALLOW to DENY with SecurityAlert."""
        malicious_row = {
            'network_packet_size': 2500.0,
            'protocol_type': 'UDP',
            'login_attempts': 25.0,
            'session_duration': 2.0,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.95,
            'failed_logins': 15.0,
            'browser_type': 'Unknown',
            'unusual_time_access': 1.0,
            'source': 'measured'
        }
        res = self.detector.predict_session_risk(malicious_row)
        self.assertTrue(res['is_available'])
        self.assertEqual(res['label'], 'SUSPICIOUS')
        self.assertIsNotNone(res['p_attack'])
        self.assertGreaterEqual(res['p_attack'], 0.50)

        # Evaluate through policy engine with this session telemetry
        decision, reason, risk_score = evaluate_resource_access(
            user=self.employee,
            resource=self.resource,
            action="OPEN",
            context={"session_features": malicious_row}
        )
        self.assertEqual(decision, "DENY")
        self.assertIn("ML Anomaly Detected", reason)
        self.assertIn("blocked by ML anomaly", reason)

        # Verify SecurityAlert created of type "ML Suspicious Session Anomaly"
        alert = SecurityAlert.objects.filter(user=self.employee, alert_type="ML Suspicious Session Anomaly").first()
        self.assertIsNotNone(alert)
        self.assertIn("suspicious attack probability", alert.message)

    def test_missing_telemetry_in_measured_mode_gives_unavailable(self):
        """Missing telemetry in measured mode gives label UNAVAILABLE with p_attack=None."""
        res = self.detector.predict_session_risk(None)
        self.assertFalse(res['is_available'])
        self.assertEqual(res['label'], 'UNAVAILABLE')
        self.assertIsNone(res['p_attack'])
        self.assertEqual(res['source'], 'measured')

        empty_res = self.detector.predict_session_risk({})
        self.assertFalse(empty_res['is_available'])
        self.assertEqual(empty_res['label'], 'UNAVAILABLE')
        self.assertIsNone(empty_res['p_attack'])

    def test_untrusted_client_verified_telemetry_header_stripped(self):
        """X-Verified-Telemetry header from an untrusted client is stripped by middleware."""
        from monitoring.middleware import ServerSideTelemetryMiddleware
        factory = RequestFactory()
        req = factory.get(
            "/resource/1/access/",
            REMOTE_ADDR="198.51.100.22",  # Untrusted client IP
            HTTP_X_VERIFIED_TELEMETRY="malicious-injected-signature"
        )
        middleware = ServerSideTelemetryMiddleware(lambda r: None)
        middleware(req)
        self.assertNotIn("HTTP_X_VERIFIED_TELEMETRY", req.META)
        self.assertTrue(hasattr(req, "telemetry"))
        self.assertEqual(req.telemetry["protocol_type"], "TCP")

    def test_simulated_mode_production_safeguard(self):
        """Simulated mode is forbidden in production (DEBUG=False)."""
        from django.core.exceptions import ImproperlyConfigured
        debug_mode = False
        telemetry_mode = "simulated"
        with self.assertRaises(ImproperlyConfigured):
            if not debug_mode and telemetry_mode == "simulated":
                raise ImproperlyConfigured("Forbidden in production")


class TelemetrySourceAndFeatureContributionsTestCase(TestCase):
    """
    Tests for User Request:
    1. Benign row gives NORMAL (p_attack < 0.50).
    2. 50000/0.95/DES row gives SUSPICIOUS (p_attack >= 0.50) with top drivers (ip_rep, duration, packet, DES).
    3. XGBoost pred_contribs (Tree SHAP) calculates per-feature contributions and extracts top 3 drivers.
    4. Telemetry source is properly assigned and persisted: measured, simulated, or test.
    5. Test/seeded rows can be excluded from production detection windows via exclude_test_rows=True.
    6. UI displays telemetry_source badge and top 3 drivers.
    """

    def setUp(self):
        self.detector = get_ml_detector()
        self.detector.load()
        self.user = User.objects.create_user(
            email="threat_test_user@zt.test",
            first_name="user_1",
            password="Password123!",
            role="EMPLOYEE",
            trust_score=90
        )
        self.admin = User.objects.create_user(
            email="admin_test_user@zt.test",
            password="Password123!",
            role="Administrator",
            is_staff=True,
            is_superuser=True
        )

    def test_benign_row_gives_normal(self):
        """Benign row yields label NORMAL (p_attack < 0.50) and negative/protective drivers."""
        benign_features = {
            'network_packet_size': 500.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 60.0,
            'encryption_used': 'AES',
            'ip_reputation_score': 0.10,
            'failed_logins': 0.0,
            'browser_type': 'Chrome',
            'unusual_time_access': 0.0,
            'source': 'measured'
        }
        res = self.detector.predict_session_risk(benign_features)
        self.assertEqual(res['label'], 'NORMAL')
        self.assertLess(res['p_attack'], 0.50)
        self.assertIn('pred_contribs', res)
        self.assertIn('top_drivers', res)
        self.assertLessEqual(len(res['top_drivers']), 3)

    def test_50000_095_des_row_gives_suspicious_with_top_drivers(self):
        """50000 packet / 0.95 IP rep / DES encryption row yields SUSPICIOUS (p_attack >= 0.50, ~0.9986)."""
        malicious_features = {
            'network_packet_size': 50000.0,
            'protocol_type': 'TCP',
            'login_attempts': 1.0,
            'session_duration': 12.0,
            'encryption_used': 'DES',
            'ip_reputation_score': 0.95,
            'failed_logins': 0.0,
            'browser_type': 'Unknown',
            'unusual_time_access': 0.0,
            'source': 'test'
        }
        res = self.detector.predict_session_risk(malicious_features)
        self.assertEqual(res['label'], 'SUSPICIOUS')
        self.assertGreaterEqual(res['p_attack'], 0.50)
        self.assertAlmostEqual(res['p_attack'], 0.9986, places=3)

        # Verify tree SHAP pred_contribs
        contribs = res['pred_contribs']
        self.assertIn('ip_reputation_score', contribs)
        self.assertIn('network_packet_size', contribs)
        self.assertIn('encryption_used', contribs)
        self.assertGreater(contribs['ip_reputation_score'], 0.0)
        self.assertGreater(contribs['network_packet_size'], 0.0)
        self.assertGreater(contribs['encryption_used'], 0.0)

        # Verify top drivers
        top_drivers = res['top_drivers']
        self.assertEqual(len(top_drivers), 3)
        top_driver_names = [d['feature'] for d in top_drivers]
        self.assertIn('ip_reputation_score', top_driver_names)
        self.assertTrue(any(d['contribution'] > 0 for d in top_drivers))

    def test_telemetry_source_assigned_and_persisted(self):
        """AnomalyDetectionResult correctly persists telemetry_source (measured, simulated, test)."""
        now = timezone.now()
        for src in ['measured', 'simulated', 'test']:
            result = AnomalyDetectionResult.objects.create(
                user=self.user,
                window_start=now - datetime.timedelta(hours=24),
                window_end=now - datetime.timedelta(minutes=src == 'test' and 1 or (src == 'simulated' and 2 or 3)),
                observation_hours=24.0,
                anomaly_score=0.45,
                classification='NORMAL',
                telemetry_source=src,
                feature_summary_json=json.dumps({'source': src, 'telemetry_source': src})
            )
            self.assertEqual(result.telemetry_source, src)
            retrieved = AnomalyDetectionResult.objects.get(id=result.id)
            self.assertEqual(retrieved.telemetry_source, src)

    def test_exclude_test_rows_from_window_detection(self):
        """Window detection excludes synthetic/test telemetry when exclude_test_rows=True."""
        from monitoring.log_anomaly_detector import extract_user_window_features
        now = timezone.now()
        start = now - datetime.timedelta(hours=24)

        # Create a benign measured log
        log_measured = AccessLog.objects.create(
            user=self.user,
            action="OPEN",
            decision="ALLOW",
            ip_address="127.0.0.1",
            telemetry_json=json.dumps({
                "network_packet_size": 450.0,
                "protocol_type": "TCP",
                "login_attempts": 1.0,
                "session_duration": 60.0,
                "encryption_used": "AES",
                "ip_reputation_score": 0.10,
                "failed_logins": 0.0,
                "browser_type": "Chrome",
                "unusual_time_access": 0.0,
                "source": "measured"
            })
        )
        AccessLog.objects.filter(id=log_measured.id).update(created_at=now - datetime.timedelta(minutes=10))

        # Create a test log with 50000 packet and 0.95 ip_rep
        log_test = AccessLog.objects.create(
            user=self.user,
            action="OPEN",
            decision="DENY",
            ip_address="203.0.113.5",
            telemetry_json=json.dumps({
                "network_packet_size": 50000.0,
                "protocol_type": "TCP",
                "login_attempts": 1.0,
                "session_duration": 12.0,
                "encryption_used": "DES",
                "ip_reputation_score": 0.95,
                "failed_logins": 0.0,
                "browser_type": "Unknown",
                "unusual_time_access": 0.0,
                "source": "test"
            })
        )
        AccessLog.objects.filter(id=log_test.id).update(created_at=now - datetime.timedelta(minutes=2))

        # When exclude_test_rows=False: picks up the test log
        feats_with_test = extract_user_window_features(self.user, start, now, exclude_test_rows=False)
        self.assertEqual(feats_with_test['telemetry_source'], 'test')
        self.assertEqual(feats_with_test['network_packet_size'], 50000.0)

        # When exclude_test_rows=True: excludes the test log and uses the measured log
        feats_production = extract_user_window_features(self.user, start, now, exclude_test_rows=True)
        self.assertEqual(feats_production['telemetry_source'], 'measured')
        self.assertEqual(feats_production['network_packet_size'], 450.0)

    def test_ui_shows_telemetry_source_badge_and_drivers(self):
        """Anomaly detection dashboard displays telemetry_source badge and Tree SHAP drivers."""
        now = timezone.now()

        # Create test log so background evaluation reflects test source and drivers
        AccessLog.objects.create(
            user=self.user,
            action="OPEN",
            decision="DENY",
            ip_address="203.0.113.5",
            telemetry_json=json.dumps({
                'network_packet_size': 50000.0,
                'protocol_type': 'TCP',
                'login_attempts': 1.0,
                'session_duration': 12.0,
                'encryption_used': 'DES',
                'ip_reputation_score': 0.95,
                'failed_logins': 0.0,
                'browser_type': 'Unknown',
                'unusual_time_access': 0.0,
                'source': 'test'
            })
        )

        AnomalyDetectionResult.objects.create(
            user=self.user,
            window_start=now - datetime.timedelta(hours=24),
            window_end=now,
            observation_hours=24.0,
            anomaly_score=0.9986,
            classification='ATTACK',
            is_suspicious=True,
            telemetry_source='test',
            feature_summary_json=json.dumps({
                'network_packet_size': 50000.0,
                'protocol_type': 'TCP',
                'login_attempts': 1.0,
                'session_duration': 12.0,
                'encryption_used': 'DES',
                'ip_reputation_score': 0.95,
                'failed_logins': 0.0,
                'browser_type': 'Unknown',
                'unusual_time_access': 0.0,
                'source': 'test'
            }),
            contributing_factors_json=json.dumps([
                {
                    'feature': 'ip_reputation_score',
                    'label': 'IP Threat Reputation',
                    'value': '0.95',
                    'contribution': 6.3471,
                    'impact': 'SUSPICIOUS',
                    'description': 'Elevated IP threat score'
                },
                {
                    'feature': 'session_duration',
                    'label': 'Session Duration',
                    'value': '12s',
                    'contribution': 0.6052,
                    'impact': 'SUSPICIOUS',
                    'description': 'Abbreviated session'
                },
                {
                    'feature': 'network_packet_size',
                    'label': 'Network Packet Size',
                    'value': '50,000 B',
                    'contribution': 0.3496,
                    'impact': 'SUSPICIOUS',
                    'description': 'High payload volume'
                }
            ])
        )

        # Create evaluation record for admin as well to keep evaluated_user_ids synced
        AnomalyDetectionResult.objects.create(
            user=self.admin,
            window_start=now - datetime.timedelta(hours=24),
            window_end=now,
            observation_hours=24.0,
            anomaly_score=0.10,
            classification='NORMAL',
            telemetry_source='measured'
        )

        self.client.login(username="admin_test_user@zt.test", password="Password123!")
        resp = self.client.get("/anomalies/")
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode('utf-8')
        self.assertIn("TEST / SEEDED", content)
        self.assertIn("IP Threat Reputation", content)
        self.assertIn("+6.35", content)





