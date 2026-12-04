"""
Zero Trust ML Threat Detector: XGBoost Anomaly & Attack Classifier.

Replaces Isolation Forest as the sole machine learning detection model.
Loads the trained XGBoost preprocessing pipeline ('zero_trust_best_model.joblib')
and optimal threshold ('zero_trust_best_threshold.joblib') via joblib.

Features (9 session & network telemetry features):
1. network_packet_size (numeric)
2. protocol_type (categorical: e.g. TCP, UDP, ICMP)
3. login_attempts (numeric)
4. session_duration (numeric)
5. encryption_used (categorical: e.g. AES, DES, TLS)
6. ip_reputation_score (numeric, range [0.0, 1.0] or [0, 100])
7. failed_logins (numeric)
8. browser_type (categorical: e.g. Chrome, Firefox, Edge, Safari, Unknown)
9. unusual_time_access (numeric: 0 or 1)

Classification rule:
- Predicts attack probability p_attack = predict_proba(X)[0][1].
- p_attack >= threshold -> ATTACK (suspicious activity).
- p_attack < threshold  -> NORMAL (benign activity).
"""

import os
import logging
import warnings
from pathlib import Path
from typing import Dict, Any, Optional, Tuple, List

# Backward-compatibility shim for unpickling ColumnTransformer across scikit-learn versions
try:
    import sklearn.compose._column_transformer as ct
    if not hasattr(ct, '_RemainderColsList'):
        class _RemainderColsList(list):
            pass
        ct._RemainderColsList = _RemainderColsList
except Exception:
    pass

import joblib
import pandas as pd
from django.conf import settings

logger = logging.getLogger(__name__)

# The nine required input features for the XGBoost pipeline
FEATURE_NAMES: List[str] = [
    'network_packet_size',
    'protocol_type',
    'login_attempts',
    'session_duration',
    'encryption_used',
    'ip_reputation_score',
    'failed_logins',
    'browser_type',
    'unusual_time_access',
]

NUMERIC_FEATURES: List[str] = [
    'network_packet_size',
    'login_attempts',
    'session_duration',
    'ip_reputation_score',
    'failed_logins',
    'unusual_time_access',
]

CATEGORICAL_FEATURES: List[str] = [
    'protocol_type',
    'encryption_used',
    'browser_type',
]


class ZeroTrustMLDetector:
    """
    Singleton ML Detector module for Zero Trust Network Session Threat Detection.
    Loads trained XGBoost pipeline ('zero_trust_best_model.joblib') and classification
    threshold ('zero_trust_best_threshold.joblib').

    Singleton pattern ensures the model is loaded once into memory and reused across
    requests, avoiding disk I/O on every prediction.
    """

    _instance = None

    def __init__(
        self,
        model_dir: Optional[Path] = None,
        model_filename: Optional[str] = None,
        threshold_filename: Optional[str] = None,
        default_threshold: float = 0.50
    ):
        try:
            if settings.configured:
                base_dir = getattr(settings, 'BASE_DIR', Path(__file__).resolve().parent.parent)
                configured_model_dir = getattr(settings, 'ML_MODEL_DIR', None)
                configured_model_filename = getattr(settings, 'ML_MODEL_FILENAME', 'zero_trust_best_model.joblib')
                configured_threshold_filename = getattr(settings, 'ML_THRESHOLD_FILENAME', 'zero_trust_best_threshold.joblib')
                configured_default_threshold = getattr(settings, 'ML_DETECTION_THRESHOLD', 0.50)
            else:
                base_dir = Path(__file__).resolve().parent.parent
                configured_model_dir = None
                configured_model_filename = 'zero_trust_best_model.joblib'
                configured_threshold_filename = 'zero_trust_best_threshold.joblib'
                configured_default_threshold = 0.50
        except Exception:
            base_dir = Path(__file__).resolve().parent.parent
            configured_model_dir = None
            configured_model_filename = 'zero_trust_best_model.joblib'
            configured_threshold_filename = 'zero_trust_best_threshold.joblib'
            configured_default_threshold = 0.50

        # Resolve model directory: supports ml_model, ml _model, or settings.ML_MODEL_DIR
        if model_dir is not None:
            self.model_dir = Path(model_dir)
        elif configured_model_dir is not None and Path(configured_model_dir).exists():
            self.model_dir = Path(configured_model_dir)
        elif (base_dir / 'ml_model').exists():
            self.model_dir = base_dir / 'ml_model'
        elif (base_dir / 'ml _model').exists():
            self.model_dir = base_dir / 'ml _model'
        else:
            self.model_dir = base_dir / 'ml_model'

        self.model_filename = model_filename or configured_model_filename
        self.threshold_filename = threshold_filename or configured_threshold_filename
        self.default_threshold = default_threshold if default_threshold is not None else configured_default_threshold

        self.model_path = self.model_dir / self.model_filename
        self.threshold_path = self.model_dir / self.threshold_filename

        self._model = None
        self._threshold = None
        self._load_error = None
        self._model_mtime = None
        self._threshold_mtime = None

    @classmethod
    def get_instance(cls) -> 'ZeroTrustMLDetector':
        """Singleton accessor for efficient reuse across Django requests."""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls):
        """Resets the singleton instance (primarily for testing)."""
        cls._instance = None

    @property
    def model(self):
        """Lazy loader for XGBoost model pipeline; auto-reloads if joblib artifact on disk changes."""
        needs_reload = False
        if self._model is not None and self.model_path.exists():
            try:
                current_mtime = os.path.getmtime(self.model_path)
                if self._model_mtime is not None and current_mtime != self._model_mtime:
                    needs_reload = True
            except OSError:
                pass
        if (self._model is None or needs_reload) and self._load_error is None:
            self.load()
        return self._model

    @property
    def threshold(self) -> float:
        """Lazy loader for classification threshold; auto-reloads if joblib artifact on disk changes."""
        needs_reload = False
        if self._threshold is not None and self.threshold_path.exists():
            try:
                current_mtime = os.path.getmtime(self.threshold_path)
                if self._threshold_mtime is not None and current_mtime != self._threshold_mtime:
                    needs_reload = True
            except OSError:
                pass
        if (self._threshold is None or needs_reload) and self._load_error is None:
            self.load()
        return self._threshold if self._threshold is not None else self.default_threshold

    def load(self) -> bool:
        """
        Loads the XGBoost pipeline model and threshold using joblib.
        Returns True if successful, False otherwise.
        """
        try:
            # Fallback path discovery if file exists under ml _model vs ml_model
            if not self.model_path.exists():
                alt_dir = (
                    self.model_dir.parent / 'ml _model'
                    if self.model_dir.name == 'ml_model'
                    else self.model_dir.parent / 'ml_model'
                )
                if (alt_dir / self.model_filename).exists():
                    self.model_dir = alt_dir
                    self.model_path = self.model_dir / self.model_filename
                    self.threshold_path = self.model_dir / self.threshold_filename

            if not self.model_path.exists():
                raise FileNotFoundError(f"XGBoost model file not found at: {self.model_path}")
            if not self.threshold_path.exists():
                raise FileNotFoundError(f"XGBoost threshold file not found at: {self.threshold_path}")

            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                self._model = joblib.load(str(self.model_path))
                raw_threshold = joblib.load(str(self.threshold_path))

            if isinstance(raw_threshold, (int, float)):
                self._threshold = float(raw_threshold)
            elif hasattr(raw_threshold, 'item'):
                self._threshold = float(raw_threshold.item())
            elif isinstance(raw_threshold, (list, tuple)) and len(raw_threshold) > 0:
                self._threshold = float(raw_threshold[0])
            else:
                self._threshold = float(raw_threshold)

            self._model_mtime = os.path.getmtime(self.model_path) if self.model_path.exists() else None
            self._threshold_mtime = os.path.getmtime(self.threshold_path) if self.threshold_path.exists() else None
            self._load_error = None
            logger.info(
                f"Successfully loaded XGBoost model from '{self.model_path}' "
                f"and threshold ({self._threshold}) from '{self.threshold_path}'"
            )
            return True
        except Exception as e:
            self._load_error = str(e)
            logger.error(f"Failed to load Zero Trust XGBoost ML model: {e}", exc_info=True)
            return False

    def validate_features(self, features: Any) -> Tuple[bool, Dict[str, Any], Optional[str]]:
        """
        Validates that required input features are provided and valid.
        Does NOT invent missing network values or inject arbitrary dummy numbers.
        If browser_type is unavailable, applies the trained pipeline's explicitly
        supported missing-value strategy (np.nan handled by categorical SimpleImputer)
        without fabricating browser values.

        Returns:
            (is_valid: bool, cleaned_features: dict, error_message: Optional[str])
        """
        import numpy as np

        if not isinstance(features, dict):
            return False, {}, "Features payload must be a dictionary."

        # The 8 non-browser features are mandatory network and session telemetry features
        required_features = [f for f in FEATURE_NAMES if f != 'browser_type']
        missing = [f for f in required_features if f not in features or features[f] is None]
        if missing:
            return (
                False,
                {},
                f"Missing required session features: {', '.join(missing)}. "
                "Safe fallback invoked; real access decisions will not use arbitrary dummy values."
            )

        cleaned: Dict[str, Any] = {}

        # Validate numeric features (all 6 required)
        for f in NUMERIC_FEATURES:
            val = features.get(f)
            try:
                num_val = float(val)
                # Normalize IP reputation score to [0.0, 1.0] if provided as [0, 100]
                if f == 'ip_reputation_score' and num_val > 1.0:
                    num_val = num_val / 100.0
                cleaned[f] = num_val
            except (ValueError, TypeError):
                return False, {}, f"Feature '{f}' must be numeric, got: {val!r}"

        # Validate required categorical features (protocol_type, encryption_used)
        for f in ['protocol_type', 'encryption_used']:
            val = features.get(f)
            if not isinstance(val, str) or not val.strip():
                return False, {}, f"Feature '{f}' must be a non-empty string, got: {val!r}"
            # Normalize to uppercase matching training categories ['TCP', 'UDP', 'ICMP'] and ['AES', 'DES']
            cleaned[f] = str(val).strip().upper()

        # browser_type handling:
        # If available, use parsed or provided string (e.g. 'Chrome', 'Firefox', 'Edge', 'Safari', 'Unknown').
        # Normalize casing to match training categories: ['Chrome', 'Edge', 'Firefox', 'Safari', 'Unknown'].
        # If unavailable (omitted, None, empty string, or np.nan), use the trained pipeline's
        # explicitly supported missing-value strategy (np.nan, which is imputed via SimpleImputer(strategy='most_frequent')).
        b_val = features.get('browser_type')
        if b_val is not None and not (isinstance(b_val, float) and np.isnan(b_val)):
            if isinstance(b_val, str) and b_val.strip():
                b_str = str(b_val).strip()
                b_cap = b_str.capitalize()
                cleaned['browser_type'] = b_cap if b_cap in ['Chrome', 'Edge', 'Firefox', 'Safari', 'Unknown'] else b_str
            else:
                cleaned['browser_type'] = np.nan
        else:
            cleaned['browser_type'] = np.nan

        return True, cleaned, None

    def predict_session_risk(self, features: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Runs XGBoost inference on the 9 session features.
        Returns a standardized detection result dictionary.

        Detection configuration:
        - Threshold: loaded from zero_trust_best_threshold.joblib (0.50).
        - Predicts probability of attack: p_attack matching ATTACK class from model.classes_.
        - Classification:
            * p_attack >= threshold -> ATTACK (is_suspicious = True)
            * p_attack < threshold  -> NORMAL (is_suspicious = False)
        """
        # 1. Check model availability
        if self.model is None:
            source = getattr(settings, 'ML_TELEMETRY_MODE', 'measured')
            return {
                'label': 'UNAVAILABLE',
                'p_attack': None,
                'source': source,
                'is_available': False,
                'classification': 'DETECTION_UNAVAILABLE',
                'attack_probability': None,
                'is_suspicious': False,
                'threshold': self.threshold,
                'fallback': True,
                'missing_features': FEATURE_NAMES.copy(),
                'reason': f"ML model not available: {self._load_error or 'Model not initialized'}",
                'features_used': None,
            }

        # 2. Validate all 9 features (Strict: no dummy values invented)
        is_valid, cleaned_features, err_msg = self.validate_features(features)
        source = (features.get('source') if isinstance(features, dict) else None) or getattr(settings, 'ML_TELEMETRY_MODE', 'measured')
        if not is_valid:
            missing_feats = [
                f for f in FEATURE_NAMES
                if not isinstance(features, dict) or f not in features or features[f] is None
            ]
            return {
                'label': 'UNAVAILABLE',
                'p_attack': None,
                'source': source,
                'is_available': False,
                'classification': 'DETECTION_UNAVAILABLE',
                'attack_probability': None,
                'is_suspicious': False,
                'threshold': self.threshold,
                'fallback': True,
                'missing_features': missing_feats,
                'reason': err_msg,
                'features_used': None,
            }

        # 3. Construct DataFrame matching the exact feature order
        try:
            df = pd.DataFrame([cleaned_features], columns=FEATURE_NAMES).astype({'browser_type': 'object'})
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                proba = self.model.predict_proba(df)

            # Read p_attack from the column that matches the ATTACK class in model.classes_ (not a hardcoded index)
            attack_idx = 1
            if hasattr(self.model, 'classes_'):
                classes = list(self.model.classes_)
                if 1 in classes:
                    attack_idx = classes.index(1)
                elif 'ATTACK' in classes:
                    attack_idx = classes.index('ATTACK')
            p_attack = float(proba[0][attack_idx])
            threshold = self.threshold
            is_suspicious = bool(p_attack >= threshold)
            label = 'SUSPICIOUS' if is_suspicious else 'NORMAL'
            classification = 'ATTACK' if is_suspicious else 'NORMAL'

            # Audit logging: logs actual sanitized feature inputs and resulting prediction (no sensitive credentials/tokens)
            logger.info(
                f"[ML INFERENCE] Sanitized features: {cleaned_features} -> "
                f"p_attack={p_attack:.4f}, threshold={threshold:.4f}, label={label}, source={source}"
            )

            reason = (
                f"Suspicious session activity (SUSPICIOUS): attack probability ({p_attack:.4f}) "
                f"meets or exceeds threshold ({threshold:.4f})"
                if is_suspicious else
                f"Normal session traffic (NORMAL): attack probability ({p_attack:.4f}) "
                f"is below threshold ({threshold:.4f})"
            )

            contrib_info = self.compute_feature_contributions(cleaned_features)

            return {
                'label': label,
                'p_attack': p_attack,
                'source': source,
                'is_available': True,
                'classification': classification,
                'attack_probability': p_attack,
                'is_suspicious': is_suspicious,
                'threshold': threshold,
                'fallback': False,
                'missing_features': [],
                'reason': reason,
                'features_used': cleaned_features,
                'pred_contribs': contrib_info.get('pred_contribs', {}),
                'top_drivers': contrib_info.get('top_drivers', []),
            }
        except Exception as e:
            logger.error(f"Error during XGBoost inference: {e}", exc_info=True)
            return {
                'label': 'UNAVAILABLE',
                'p_attack': None,
                'source': source,
                'is_available': False,
                'classification': 'DETECTION_UNAVAILABLE',
                'attack_probability': None,
                'is_suspicious': False,
                'threshold': self.threshold,
                'fallback': True,
                'missing_features': [],
                'reason': f"Inference execution failure: {str(e)}",
                'features_used': cleaned_features,
                'pred_contribs': {},
                'top_drivers': [],
            }

    def compute_feature_contributions(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculates exact per-feature contributions using XGBoost's Tree SHAP algorithm (pred_contribs=True).
        Aggregates one-hot encoded categories back to the 9 original features and identifies
        the top 3 feature drivers influencing the prediction.
        """
        if self.model is None or not isinstance(features, dict):
            return {'pred_contribs': {}, 'top_drivers': []}

        try:
            is_valid, cleaned, _ = self.validate_features(features)
            if not is_valid:
                return {'pred_contribs': {}, 'top_drivers': []}

            import xgboost as xgb
            df = pd.DataFrame([cleaned], columns=FEATURE_NAMES).astype({'browser_type': 'object'})

            preprocessor = self.model.named_steps['preprocessor']
            classifier = self.model.named_steps['classifier']

            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                X_trans = preprocessor.transform(df)

            cat_encoder = preprocessor.named_transformers_['categorical'].named_steps['encoder']
            cat_features = list(cat_encoder.get_feature_names_out(CATEGORICAL_FEATURES))
            all_features = NUMERIC_FEATURES + cat_features

            booster = classifier.get_booster()
            dmatrix = xgb.DMatrix(X_trans, feature_names=all_features)
            contribs = booster.predict(dmatrix, pred_contribs=True)[0]

            feat_contribs = dict(zip(all_features, contribs[:-1]))

            # Map back to 9 original features
            orig_contribs = {}
            for f in NUMERIC_FEATURES:
                orig_contribs[f] = float(feat_contribs.get(f, 0.0))

            for cat_parent in CATEGORICAL_FEATURES:
                orig_contribs[cat_parent] = float(sum(
                    feat_contribs[k] for k in all_features if k.startswith(cat_parent + '_')
                ))

            # Metadata for human-readable labels and descriptions
            labels_map = {
                'ip_reputation_score': ('IP Threat Reputation', f"{float(cleaned['ip_reputation_score']):.2f}"),
                'network_packet_size': ('Network Packet Size', f"{float(cleaned['network_packet_size']):,.0f} B"),
                'encryption_used': (f"Encryption ({cleaned.get('encryption_used', 'Unknown')})", str(cleaned.get('encryption_used', 'Unknown'))),
                'session_duration': ('Session Duration', f"{float(cleaned['session_duration']):.0f}s"),
                'failed_logins': ('Failed Logins', f"{int(cleaned['failed_logins'])} fail"),
                'login_attempts': ('Login Attempts', f"{int(cleaned['login_attempts'])} att"),
                'unusual_time_access': ('Off-Hours Access', 'Yes' if cleaned['unusual_time_access'] else 'No'),
                'browser_type': (f"Browser ({cleaned.get('browser_type') or 'Unknown'})", str(cleaned.get('browser_type') or 'Unknown')),
                'protocol_type': (f"Protocol ({cleaned.get('protocol_type', 'TCP')})", str(cleaned.get('protocol_type', 'TCP'))),
            }

            has_positive = any(v > 0.0001 for v in orig_contribs.values())
            if has_positive:
                sorted_feats = sorted(orig_contribs.items(), key=lambda x: (x[1] > 0, x[1]), reverse=True)
            else:
                sorted_feats = sorted(orig_contribs.items(), key=lambda x: abs(x[1]), reverse=True)

            all_drivers = []
            for feat, val in sorted_feats:
                label_tuple = labels_map.get(feat, (feat.replace('_', ' ').title(), str(cleaned.get(feat, ''))))
                val_contrib = round(val, 4)
                all_drivers.append({
                    'feature': feat,
                    'label': label_tuple[0],
                    'value': label_tuple[1],
                    'contribution': val_contrib,
                    'impact': 'SUSPICIOUS' if val > 0 else 'BENIGN',
                    'severity': 'HIGH' if val >= 0.5 else ('MEDIUM' if val > 0 else 'LOW'),
                    'description': f"{label_tuple[0]} contribution: {val_contrib:+.4f} log-odds toward {'ATTACK' if val > 0 else 'NORMAL'}."
                })

            top_drivers = all_drivers[:3]

            return {
                'pred_contribs': {k: round(v, 4) for k, v in orig_contribs.items()},
                'top_drivers': top_drivers,
                'all_drivers': all_drivers,
            }
        except Exception as e:
            logger.error(f"Failed to compute XGBoost pred_contribs: {e}", exc_info=True)
            return {'pred_contribs': {}, 'top_drivers': []}


def parse_browser_type(user_agent: str) -> str:
    """Parses standard browser type from HTTP User-Agent string."""
    if not user_agent:
        return 'Unknown'
    ua = user_agent.lower()
    if 'edg' in ua or 'edge' in ua:
        return 'Edge'
    elif 'chrome' in ua or 'crios' in ua:
        return 'Chrome'
    elif 'firefox' in ua or 'fxios' in ua:
        return 'Firefox'
    elif 'safari' in ua and 'chrome' not in ua:
        return 'Safari'
    elif 'opera' in ua or 'opr' in ua:
        return 'Opera'
    elif 'trident' in ua or 'msie' in ua:
        return 'Internet Explorer'
    return 'Unknown'


def extract_legitimate_session_features(
    request=None,
    user=None,
    explicit_telemetry: Optional[Dict[str, Any]] = None,
    allow_baseline: bool = False,
    context: Optional[Dict[str, Any]] = None
) -> Optional[Dict[str, Any]]:
    """
    Extracts the nine session telemetry features for XGBoost ML inference.
    Order of precedence:
    1. explicit_telemetry dictionary (if provided).
    2. request.telemetry (if established by ServerSideTelemetryMiddleware).
    3. Server-side measured telemetry or verified proxy headers.
    """
    if explicit_telemetry and isinstance(explicit_telemetry, dict):
        return explicit_telemetry

    if request is not None and hasattr(request, 'telemetry') and request.telemetry:
        return request.telemetry

    from django.conf import settings
    mode = getattr(settings, 'ML_TELEMETRY_MODE', 'measured')

    meta = getattr(request, 'META', {}) if request else {}
    has_verified = bool(meta.get('HTTP_X_VERIFIED_TELEMETRY'))

    if has_verified or mode == 'simulated':
        from monitoring.middleware import build_server_side_telemetry
        return build_server_side_telemetry(request=request, user=user, context=context)

    # In measured mode without middleware telemetry and without verified proxy header:
    return None



# Module-level convenience functions
def get_ml_detector() -> ZeroTrustMLDetector:
    """Returns singleton instance of the XGBoost ML detector."""
    return ZeroTrustMLDetector.get_instance()


def evaluate_session_telemetry(features: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Convenience helper to evaluate session telemetry dictionary using XGBoost."""
    return get_ml_detector().predict_session_risk(features)
