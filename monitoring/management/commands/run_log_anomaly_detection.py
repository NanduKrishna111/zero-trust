import datetime
from django.core.management.base import BaseCommand
from django.utils import timezone
from monitoring.log_anomaly_detector import (
    XGBoostLogThreatDetector,
    get_log_anomaly_detector
)


class Command(BaseCommand):
    help = (
        "Runs out-of-band behavioral threat detection over MySQL AccessLogs using XGBoost. "
        "Aggregates 9 validated features over a configurable observation window, computes attack probabilities, "
        "and persists investigative results without blocking user traffic or overriding authorization policies."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            '--hours',
            type=float,
            default=24.0,
            help='Observation window duration in hours looking back from now (default: 24.0)'
        )
        parser.add_argument(
            '--threshold',
            type=float,
            default=None,
            help='Custom attack probability threshold in [0.0, 1.0] to flag suspicious activity (default from model: 0.50)'
        )
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='Evaluate and output threat scores without persisting results to the database'
        )

    def handle(self, *args, **options):
        hours = options['hours']
        threshold = options['threshold']
        dry_run = options['dry_run']

        window_end = timezone.now()
        window_start = window_end - datetime.timedelta(hours=hours)

        self.stdout.write(self.style.MIGRATE_HEADING("=" * 70))
        self.stdout.write(self.style.MIGRATE_HEADING("Zero Trust XGBoost Log & Session Threat Detection"))
        self.stdout.write(self.style.MIGRATE_HEADING("=" * 70))
        self.stdout.write(f"Observation Window : {window_start.strftime('%Y-%m-%d %H:%M:%S %Z')} to {window_end.strftime('%Y-%m-%d %H:%M:%S %Z')} ({hours} hours)")
        self.stdout.write(f"Dry Run Mode       : {dry_run}")

        detector = get_log_anomaly_detector()
        if threshold is not None:
            detector.threshold = threshold
        self.stdout.write(f"Detection Threshold: {detector.threshold:.4f} (scores >= threshold flagged as ATTACK)")
        self.stdout.write(f"Model Artifact Path: {detector.model_path}")
        self.stdout.write(f"Model Architecture : {detector.training_source}")

        results = detector.analyze_window(
            window_start=window_start,
            window_end=window_end,
            persist=not dry_run
        )

        total_users = len(results)
        flagged_count = sum(1 for r in results if r.is_suspicious)

        self.stdout.write(f"\nAnalyzed {total_users} active users in the observation window.")
        self.stdout.write(f"Flagged {flagged_count} potential threat pattern(s).\n")

        if not results:
            self.stdout.write(self.style.NOTICE("No access logs found in the specified observation window."))
            return

        # Display table of results
        self.stdout.write("-" * 90)
        self.stdout.write(f"{'User':<25} | {'Score':<8} | {'Flag':<11} | {'Status':<13} | {'Contributing Factors'}")
        self.stdout.write("-" * 90)

        for res in sorted(results, key=lambda x: (x.anomaly_score is not None, x.anomaly_score if x.anomaly_score is not None else -1.0), reverse=True):
            user_str = res.user.email if hasattr(res.user, 'email') and res.user.email else str(res.user)
            flag_str = res.classification or ("ATTACK" if res.is_suspicious else "NORMAL")

            factors = res.contributing_factors
            if factors:
                factor_summary = ", ".join(f.get('label', f.get('feature', '')) for f in factors[:2])
                if len(factors) > 2:
                    factor_summary += f" (+{len(factors)-2} more)"
            else:
                factor_summary = "None (Within expected bounds)"

            score_str = f"{res.anomaly_score:<8.4f}" if res.anomaly_score is not None else "UNAVAIL "
            line = f"{user_str[:25]:<25} | {score_str} | {flag_str:<11} | {res.investigation_status:<13} | {factor_summary}"
            if res.is_suspicious:
                self.stdout.write(self.style.ERROR(line))
            elif res.classification == "DETECTION_UNAVAILABLE":
                self.stdout.write(self.style.WARNING(line))
            else:
                self.stdout.write(self.style.SUCCESS(line))

        self.stdout.write("-" * 90)
        self.stdout.write(self.style.NOTICE(
            "\nNOTE: XGBoost threat detections represent statistical attack risk scores to assist security triage. "
            "They do NOT independently bypass explicit Zero Trust RBAC authorization policies."
        ))
