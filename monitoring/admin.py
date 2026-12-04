from django.contrib import admin
from .models import AccessLog, SecurityAlert, AnomalyDetectionResult


@admin.register(AccessLog)
class AccessLogAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'resource', 'action', 'decision', 'risk_score', 'ip_address', 'created_at')
    list_filter = ('decision', 'action')
    search_fields = ('ip_address', 'device', 'reason')


@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ('id', 'alert_type', 'user', 'resource', 'risk_score', 'ip_address', 'created_at')
    list_filter = ('alert_type',)
    search_fields = ('alert_type', 'message', 'ip_address')


@admin.register(AnomalyDetectionResult)
class AnomalyDetectionResultAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'anomaly_score', 'is_suspicious', 'investigation_status', 'window_start', 'window_end', 'created_at')
    list_filter = ('is_suspicious', 'investigation_status')
    search_fields = ('user__email', 'investigation_notes')

