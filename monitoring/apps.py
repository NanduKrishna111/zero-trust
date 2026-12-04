import os
import threading
import logging
from django.apps import AppConfig

logger = logging.getLogger(__name__)


class MonitoringConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'monitoring'

    def ready(self):
        """
        Pre-warms the XGBoost ML model and heavy scientific libraries in a background
        thread upon server startup to eliminate cold-start delay on first request.
        """
        # Run only in the main worker process when runserver is active
        if os.environ.get('RUN_MAIN') == 'true' or not os.environ.get('DJANGO_SETTINGS_MODULE'):
            def _warmup_ml():
                try:
                    from monitoring.ml_detector import get_ml_detector
                    detector = get_ml_detector()
                    detector.load()
                    logger.info("[STARTUP] Zero Trust XGBoost detector pre-warmed into memory successfully.")
                except Exception as exc:
                    logger.debug(f"[STARTUP] ML pre-warm skipped or deferred: {exc}")

            threading.Thread(target=_warmup_ml, daemon=True, name="zt-ml-warmup").start()
