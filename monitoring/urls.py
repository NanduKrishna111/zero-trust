from django.urls import path
from . import views

urlpatterns = [
    path("access-logs/", views.access_logs_view, name="access_logs"),
    path("security-alerts/", views.security_alerts_view, name="security_alerts"),
    path("my-access-logs/", views.my_access_logs_view, name="my_access_logs"),
    path("anomalies/", views.anomaly_detection_view, name="log_anomalies"),
    path("anomalies/<int:result_id>/update-status/", views.anomaly_update_status_view, name="anomaly_update_status"),
]

