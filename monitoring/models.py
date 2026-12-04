import json
from django.db import models
from django.conf import settings
from resources.models import CloudResource


class AccessLog(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )
    resource = models.ForeignKey(
        CloudResource,
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )
    action = models.CharField(max_length=50, default='LOGIN')
    decision = models.CharField(max_length=20)
    reason = models.TextField(null=True, blank=True)
    device = models.CharField(max_length=200, default='Unknown')
    ip_address = models.CharField(max_length=100, default='0.0.0.0')
    location = models.CharField(max_length=100, default='dynamic')
    time = models.IntegerField(default=12)
    risk_score = models.FloatField(default=0.0)
    attack_probability = models.FloatField(null=True, blank=True, default=None)
    telemetry_json = models.TextField(null=True, blank=True, default=None)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'security_accesslog'  # keeps existing MySQL table

    @property
    def telemetry(self):
        if not self.telemetry_json:
            return {}
        try:
            return json.loads(self.telemetry_json)
        except Exception:
            return {}

    @property
    def is_simulated(self):
        return self.telemetry.get('source') == 'simulated' or bool(self.reason and self.reason.startswith('[SIMULATED]'))

    @property
    def telemetry_source(self):
        t = self.telemetry
        if t.get('source'):
            return t.get('source')
        if t.get('telemetry_source'):
            return t.get('telemetry_source')
        if t.get('is_test') or (self.ip_address and self.ip_address.startswith('203.0.113.')):
            return 'test'
        if self.is_simulated:
            return 'simulated'
        return 'measured'

    def __str__(self):
        user_str = self.user.email if self.user and hasattr(self.user, 'email') else 'Anonymous'
        res_str = self.resource.resource_name if self.resource else 'System'
        return f"{user_str} -> {res_str} [{self.action}]: {self.decision}"


class SecurityAlert(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )
    resource = models.ForeignKey(
        CloudResource,
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )
    alert_type = models.CharField(max_length=100)
    message = models.TextField()
    risk_score = models.FloatField(default=0.0)
    attack_probability = models.FloatField(null=True, blank=True, default=None)
    ip_address = models.CharField(max_length=100, default='0.0.0.0')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'security_securityalert'  # keeps existing MySQL table

    def __str__(self):
        user_str = self.user.email if self.user and hasattr(self.user, 'email') else 'Anonymous'
        return f"[{self.alert_type}] {user_str} - {self.message}"


class AnomalyDetectionResult(models.Model):
    """
    Persisted results from the Zero Trust XGBoost Threat Detection analyzer.
    Stores observation window, user reference, normalized threat score (attack probability),
    suspicious flag, feature summary, and investigation workflow status.
    Uses TextField for JSON serialization to maintain 100% compatibility with MySQL 5.6.
    """
    INVESTIGATION_STATUS_CHOICES = [
        ('PENDING', 'Pending Review'),
        ('UNDER_INVESTIGATION', 'Under Investigation'),
        ('RESOLVED_BENIGN', 'Resolved - Benign Activity'),
        ('RESOLVED_SUSPICIOUS', 'Resolved - Confirmed Suspicious'),
        ('DISMISSED', 'Dismissed / False Positive'),
        ('TELEMETRY_UNAVAILABLE', 'Telemetry Unavailable'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='anomaly_reports'
    )
    window_start = models.DateTimeField()
    window_end = models.DateTimeField()
    observation_hours = models.FloatField(default=24.0)

    # Anomaly score normalized between 0.0 (normal) and 1.0 (highly anomalous)
    # May be None if network telemetry is unavailable or unverified
    anomaly_score = models.FloatField(null=True, blank=True, default=None)
    raw_decision_score = models.FloatField(null=True, blank=True, default=None)
    classification = models.CharField(max_length=30, default='NORMAL')
    is_suspicious = models.BooleanField(default=False)
    threshold = models.FloatField(default=0.50)
    TELEMETRY_SOURCE_CHOICES = [
        ('measured', 'Measured'),
        ('simulated', 'Simulated'),
        ('test', 'Test / Synthetic'),
    ]
    telemetry_source = models.CharField(
        max_length=20,
        default='measured',
        choices=TELEMETRY_SOURCE_CHOICES
    )

    # Serialized JSON text fields for MySQL 5.6 compatibility
    feature_summary_json = models.TextField(default='{}')
    contributing_factors_json = models.TextField(default='[]')

    investigation_status = models.CharField(
        max_length=30,
        choices=INVESTIGATION_STATUS_CHOICES,
        default='PENDING'
    )
    investigation_notes = models.TextField(blank=True, default='')
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reviewed_anomaly_reports'
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = 'security_anomalydetectionresult'
        ordering = ['-created_at', '-anomaly_score']
        unique_together = [['user', 'window_start', 'window_end']]

    def __str__(self):
        user_email = self.user.email if self.user else 'System/Unassigned'
        flag_str = self.classification or ('ATTACK' if self.is_suspicious else 'NORMAL')
        score_str = f"{self.anomaly_score:.4f}" if self.anomaly_score is not None else "UNAVAILABLE"
        return f"[{flag_str}] {user_email} (Score: {score_str}, Source: {self.telemetry_source}, Status: {self.investigation_status})"

    @property
    def feature_summary(self):
        try:
            return json.loads(self.feature_summary_json)
        except Exception:
            return {}

    @feature_summary.setter
    def feature_summary(self, val):
        self.feature_summary_json = json.dumps(val or {})

    @property
    def contributing_factors(self):
        try:
            return json.loads(self.contributing_factors_json)
        except Exception:
            return []

    @contributing_factors.setter
    def contributing_factors(self, val):
        self.contributing_factors_json = json.dumps(val or [])

    @property
    def top_drivers(self):
        """Returns top feature drivers computed via XGBoost pred_contribs."""
        factors = self.contributing_factors
        drivers = [f for f in factors if isinstance(f, dict) and 'contribution' in f]
        return drivers[:3] if drivers else factors[:3]


