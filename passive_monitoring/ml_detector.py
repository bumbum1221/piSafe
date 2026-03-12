"""
ML Detection System
Hybrid approach: Supervised (Random Forest) + Unsupervised (Isolation Forest)
with ensemble voting for final decision.
"""

import os
import json
import time
import logging
import threading
import numpy as np

logger = logging.getLogger(__name__)

MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'ml_models')
SUPERVISED_MODEL_PATH = os.path.join(MODEL_DIR, 'supervised_model.pkl')
BASELINE_MODEL_PATH = os.path.join(MODEL_DIR, 'baseline_model.pkl')
SCALER_PATH = os.path.join(MODEL_DIR, 'scaler.pkl')
LABEL_ENCODER_PATH = os.path.join(MODEL_DIR, 'label_encoder.pkl')
BASELINE_DATA_PATH = os.path.join(MODEL_DIR, 'baseline_data.json')

# Attack type labels matching Bot-IoT / common datasets
ATTACK_LABELS = [
    'Normal', 'DDoS', 'DoS', 'Reconnaissance', 'Theft',
    'PortScan', 'BotNet', 'BruteForce', 'Infiltration', 'Unknown'
]

# Rule-based thresholds for fallback detection
RULE_THRESHOLDS = {
    'ddos_pps': 1000,           # packets/sec threshold for DDoS (raised from 500)
    'ddos_bps': 5_000_000,      # bytes/sec threshold for DDoS (raised from 1M)
    'portscan_syn_ratio': 0.6,  # SYN packets / total > threshold (raised from 0.4)
    'portscan_rst_ratio': 0.5,  # RST packets / total > threshold (raised from 0.3)
    'portscan_min_pkts': 30,    # Minimum packets to evaluate (raised from 10)
    'botnet_iat_std': 0.3,      # Low IAT std = regular beacons (tightened from 1.0)
    'botnet_iat_mean_max': 60,  # Regular intervals < 1 min (tightened from 120)
    'botnet_min_pkts': 50,      # Minimum packets for beacon detection
    'exfil_bytes': 2_000_000,   # Large data transfer (raised from 500K)
    'exfil_min_duration': 5,    # Minimum duration for exfil (seconds)
}

# Well-known benign destination ports — flows to these services at normal
# rates should never trigger alerts.
BENIGN_DST_PORTS = {
    53,     # DNS
    80,     # HTTP
    443,    # HTTPS / TLS
    123,    # NTP
    853,    # DNS-over-TLS
    993,    # IMAPS
    995,    # POP3S
    587,    # SMTP submission
    8080,   # HTTP-alt
    8443,   # HTTPS-alt
    5353,   # mDNS
    67, 68, # DHCP
}

# Maximum packets/sec for a single flow to still be considered benign
# when it targets a well-known port.
BENIGN_PPS_CAP = 200


class MLDetector:
    """
    Hybrid ML detection combining supervised attack classification
    and unsupervised anomaly detection with ensemble voting.
    """

    def __init__(self):
        self.supervised_model = None
        self.baseline_model = None
        self.scaler = None
        self.label_encoder = None
        self.is_supervised_ready = False
        self.is_baseline_ready = False
        self.baseline_training_data = []
        self.baseline_min_samples = 100       # Min samples before training
        self.baseline_learning = False

        # Detection stats
        self.stats = {
            'total_predictions': 0,
            'attacks_detected': 0,
            'anomalies_detected': 0,
            'rule_based_detections': 0,
        }
        self._lock = threading.Lock()

        # Ensure model directory exists
        os.makedirs(MODEL_DIR, exist_ok=True)
        self._load_models()

    def _load_models(self):
        """Try to load pre-trained models from disk. Auto-train if none exist."""
        try:
            import joblib

            loaded = False
            if os.path.exists(SUPERVISED_MODEL_PATH):
                self.supervised_model = joblib.load(SUPERVISED_MODEL_PATH)
                self.is_supervised_ready = True
                logger.info("Supervised model loaded successfully")
                loaded = True
            if os.path.exists(SCALER_PATH):
                self.scaler = joblib.load(SCALER_PATH)
                logger.info("Feature scaler loaded")
            if os.path.exists(LABEL_ENCODER_PATH):
                self.label_encoder = joblib.load(LABEL_ENCODER_PATH)
                logger.info("Label encoder loaded")
            if os.path.exists(BASELINE_MODEL_PATH):
                self.baseline_model = joblib.load(BASELINE_MODEL_PATH)
                self.is_baseline_ready = True
                logger.info("Baseline anomaly model loaded")

            # Auto-train if no supervised model exists
            if not loaded:
                logger.info("No pre-trained supervised model found — auto-training with synthetic dataset...")
                self._auto_train_supervised()

        except ImportError:
            logger.warning("joblib not installed – ML models cannot be loaded")
        except Exception as e:
            logger.error(f"Error loading ML models: {e}")

    def _auto_train_supervised(self):
        """Auto-train the supervised model using the real UNSW-NB15 dataset."""
        try:
            from sklearn.ensemble import RandomForestClassifier, IsolationForest
            from sklearn.preprocessing import StandardScaler, LabelEncoder
            from sklearn.model_selection import train_test_split
            from sklearn.metrics import classification_report
            import joblib

            from passive_monitoring.attack_dataset import load_dataset

            logger.info("="*60)
            logger.info("AUTO-TRAINING ON UNSW-NB15 DATASET")
            logger.info("="*60)

            X_train_raw, y_train_raw, X_test_raw, y_test_raw = load_dataset()
            logger.info(f"Training data: {X_train_raw.shape[0]} samples, {X_train_raw.shape[1]} features")

            # Encode labels
            le = LabelEncoder()
            y_train_enc = le.fit_transform(y_train_raw)

            # If we have a separate test set, use it; otherwise split
            if X_test_raw is not None and y_test_raw is not None:
                y_test_enc = le.transform(y_test_raw)
                X_train, X_test = X_train_raw, X_test_raw
                y_train, y_test = y_train_enc, y_test_enc
                logger.info(f"Using separate test set: {X_test.shape[0]} samples")
            else:
                X_train, X_test, y_train, y_test = train_test_split(
                    X_train_raw, y_train_enc, test_size=0.2, random_state=42, stratify=y_train_enc
                )

            # Scale features
            scaler = StandardScaler()
            X_train_scaled = scaler.fit_transform(X_train)
            X_test_scaled = scaler.transform(X_test)

            # Train supervised classifier
            logger.info("Training RandomForest classifier on UNSW-NB15...")
            model = RandomForestClassifier(
                n_estimators=200,
                max_depth=30,
                random_state=42,
                n_jobs=-1,
                class_weight='balanced',
                min_samples_split=5,
                min_samples_leaf=2,
            )
            model.fit(X_train_scaled, y_train)

            accuracy = model.score(X_test_scaled, y_test)
            logger.info(f"Supervised model accuracy: {accuracy:.4f}")

            y_pred = model.predict(X_test_scaled)
            report = classification_report(y_test, y_pred, target_names=le.classes_, zero_division=0)
            logger.info(f"Classification Report:\n{report}")

            # Train baseline anomaly detector on normal traffic only
            logger.info("Training IsolationForest baseline on normal traffic...")
            normal_mask = (y_train_raw == 'Normal')
            X_normal = scaler.transform(X_train_raw[normal_mask])
            baseline = IsolationForest(
                n_estimators=100,
                contamination=0.05,
                random_state=42,
                n_jobs=-1,
            )
            baseline.fit(X_normal)

            # Save all models
            joblib.dump(model, SUPERVISED_MODEL_PATH)
            joblib.dump(scaler, SCALER_PATH)
            joblib.dump(le, LABEL_ENCODER_PATH)
            joblib.dump(baseline, BASELINE_MODEL_PATH)

            self.supervised_model = model
            self.scaler = scaler
            self.label_encoder = le
            self.baseline_model = baseline
            self.is_supervised_ready = True
            self.is_baseline_ready = True

            logger.info(f"✅ UNSW-NB15 training complete! Accuracy: {accuracy:.2%}")
            logger.info(f"   Classes: {list(le.classes_)}")
            logger.info(f"   Dataset: UNSW-NB15 (UNSW Canberra Cyber Range Lab)")
            logger.info(f"   Models saved to: {MODEL_DIR}")

        except FileNotFoundError as e:
            logger.warning(f"Dataset not found, ML will use rule-based detection: {e}")
        except ImportError as e:
            logger.error(f"Missing dependency for auto-training: {e}")
        except Exception as e:
            logger.error(f"Auto-training failed: {e}", exc_info=True)

    def _rule_based_detection(self, features):
        """
        Fallback rule-based detection when ML models are not trained.
        Returns (is_attack, attack_type, confidence).
        """
        pps = features.get('flow_packets_per_sec', 0)
        bps = features.get('flow_bytes_per_sec', 0)
        syn_count = features.get('syn_flag_count', 0)
        total_pkts = features.get('total_fwd_packets', 0) + features.get('total_bwd_packets', 0)
        iat_std = features.get('flow_iat_std', 999)
        iat_mean = features.get('flow_iat_mean', 999)
        total_bytes = features.get('total_bytes', 0)
        rst_count = features.get('rst_flag_count', 0)
        duration = features.get('duration', 0)
        fin_count = features.get('fin_flag_count', 0)
        dst_port = int(features.get('dst_port', 0))

        # ── Benign-flow fast-path ──
        # Normal traffic to well-known services at reasonable rates is benign.
        if dst_port in BENIGN_DST_PORTS and pps < BENIGN_PPS_CAP:
            return False, 'Normal', 0.0

        # DDoS detection — only at very high rates
        if pps > RULE_THRESHOLDS['ddos_pps'] or bps > RULE_THRESHOLDS['ddos_bps']:
            conf = min(0.95, 0.6 + (pps / 5000))
            with self._lock:
                self.stats['rule_based_detections'] += 1
            return True, 'DDoS', conf

        # Port scan detection (high SYN ratio with high RST ratio)
        if total_pkts > RULE_THRESHOLDS['portscan_min_pkts']:
            syn_ratio = syn_count / total_pkts if total_pkts > 0 else 0
            rst_ratio = rst_count / total_pkts if total_pkts > 0 else 0
            ack_ratio = features.get('ack_flag_count', 0) / total_pkts if total_pkts > 0 else 1
            is_scan = (
                (syn_ratio > RULE_THRESHOLDS['portscan_syn_ratio'] and rst_count > 10)
                or (rst_ratio > RULE_THRESHOLDS['portscan_rst_ratio'] and syn_count > 15)
                or (syn_ratio > 0.5 and rst_ratio > 0.3 and ack_ratio < 0.1)
            )
            if is_scan:
                conf = min(0.90, 0.5 + syn_ratio * 0.3 + rst_ratio * 0.3)
                with self._lock:
                    self.stats['rule_based_detections'] += 1
                return True, 'PortScan', conf

        # Botnet beacon detection (very regular timing, many packets)
        if (total_pkts > RULE_THRESHOLDS['botnet_min_pkts']
                and iat_std < RULE_THRESHOLDS['botnet_iat_std']
                and 0 < iat_mean < RULE_THRESHOLDS['botnet_iat_mean_max']
                and duration > 60):
            conf = min(0.80, 0.4 + (1.0 / (iat_std + 0.1)))
            with self._lock:
                self.stats['rule_based_detections'] += 1
            return True, 'BotNet', conf

        # Data exfiltration (large one-way transfer, sustained)
        fwd_bytes = features.get('total_fwd_bytes', 0)
        bwd_bytes = features.get('total_bwd_bytes', 0)
        if (fwd_bytes > RULE_THRESHOLDS['exfil_bytes']
                and bwd_bytes < fwd_bytes * 0.05
                and duration > RULE_THRESHOLDS['exfil_min_duration']):
            conf = min(0.75, 0.4 + (fwd_bytes / 5_000_000))
            with self._lock:
                self.stats['rule_based_detections'] += 1
            return True, 'Theft', conf

        return False, 'Normal', 0.0

    def _supervised_predict(self, unsw_vector):
        """Run supervised model prediction using UNSW-NB15 mapped features."""
        if not self.is_supervised_ready or self.supervised_model is None:
            return None, None, 0.0

        try:
            X = unsw_vector.reshape(1, -1)
            if self.scaler:
                X = self.scaler.transform(X)

            proba = self.supervised_model.predict_proba(X)[0]
            pred_idx = np.argmax(proba)
            confidence = float(proba[pred_idx])

            if self.label_encoder:
                attack_type = self.label_encoder.inverse_transform([pred_idx])[0]
            else:
                attack_type = ATTACK_LABELS[pred_idx] if pred_idx < len(ATTACK_LABELS) else 'Unknown'

            is_attack = attack_type != 'Normal' and confidence > 0.85
            return is_attack, attack_type, confidence

        except Exception as e:
            logger.error(f"Supervised prediction error: {e}")
            return None, None, 0.0

    def _baseline_predict(self, unsw_vector):
        """Run baseline anomaly detection using UNSW-format features."""
        if not self.is_baseline_ready or self.baseline_model is None:
            return None, 0.0

        try:
            X = unsw_vector.reshape(1, -1)
            if self.scaler:
                X = self.scaler.transform(X)

            score = self.baseline_model.decision_function(X)[0]
            prediction = self.baseline_model.predict(X)[0]

            is_anomaly = prediction == -1
            anomaly_score = float(-score)  # Higher = more anomalous

            return is_anomaly, anomaly_score

        except Exception as e:
            logger.error(f"Baseline prediction error: {e}")
            return None, 0.0

    def predict(self, features, feature_vector):
        """
        Run ensemble prediction combining supervised + baseline + rules.

        The supervised model (RandomForest trained on UNSW-NB15) uses
        42 UNSW-format features mapped from our live-extracted features.
        The baseline model (IsolationForest) uses the same UNSW features
        for consistency with the scaler.

        Returns:
            dict with keys: is_attack, attack_type, confidence, is_anomaly,
                           anomaly_score, detection_source, reasons
        """
        result = {
            'is_attack': False,
            'attack_type': 'Normal',
            'confidence': 0.0,
            'is_anomaly': False,
            'anomaly_score': 0.0,
            'detection_source': 'none',
            'reasons': [],
        }

        with self._lock:
            self.stats['total_predictions'] += 1

        # ── Benign-flow fast-path ──
        # Skip ML entirely for low-rate flows to well-known service ports.
        dst_port = int(features.get('dst_port', 0))
        pps = features.get('flow_packets_per_sec', 0)
        total_pkts = features.get('total_fwd_packets', 0) + features.get('total_bwd_packets', 0)
        if dst_port in BENIGN_DST_PORTS and pps < BENIGN_PPS_CAP and total_pkts < 500:
            return result

        # Map live features → UNSW-NB15 format for supervised model
        try:
            from passive_monitoring.attack_dataset import map_live_features_to_unsw
            unsw_vector = map_live_features_to_unsw(features)
        except Exception as e:
            logger.error(f"Feature mapping error: {e}")
            unsw_vector = feature_vector  # fallback

        # 1) Supervised model (uses UNSW-mapped features)
        sup_attack, sup_type, sup_conf = self._supervised_predict(unsw_vector)

        # 2) Baseline anomaly model (uses UNSW-mapped features for scaler consistency)
        base_anomaly, base_score = self._baseline_predict(unsw_vector)

        # 3) Rule-based fallback
        rule_attack, rule_type, rule_conf = self._rule_based_detection(features)

        # --- Ensemble voting (conservative) ---
        #
        # Over-all philosophy: require STRONG evidence before flagging a flow
        # as an attack.  A single weak signal is never enough.

        # Priority 1: High-confidence rule-based detection (clear-cut patterns)
        if rule_attack and rule_conf >= 0.7:
            result['is_attack'] = True
            result['attack_type'] = rule_type
            result['confidence'] = rule_conf
            result['detection_source'] = 'rules'
            result['reasons'].append(f"Rule-based: {rule_type} ({rule_conf:.0%})")
            if sup_attack and sup_conf > 0.8:
                result['confidence'] = min(0.98, rule_conf * 0.5 + sup_conf * 0.5)
                result['detection_source'] = 'rules+supervised'
                result['reasons'].append(f"Supervised confirms: {sup_type} ({sup_conf:.0%})")

        # Priority 2: Both supervised AND baseline agree on attack
        elif sup_attack and sup_conf > 0.85 and base_anomaly and base_score > 0.3:
            result['is_attack'] = True
            result['attack_type'] = sup_type or 'Unknown'
            result['confidence'] = min(0.95, sup_conf * 0.6 + 0.35)
            result['is_anomaly'] = True
            result['anomaly_score'] = base_score
            result['detection_source'] = 'ensemble'
            result['reasons'].append(f"Supervised: {sup_type} ({sup_conf:.0%})")
            result['reasons'].append(f"Baseline anomaly (score: {base_score:.2f})")

        # Priority 3: Only supervised says attack — require very high confidence
        elif sup_attack and sup_conf > 0.92:
            result['is_attack'] = True
            result['attack_type'] = sup_type or 'Unknown'
            result['confidence'] = sup_conf * 0.70
            result['detection_source'] = 'supervised'
            result['reasons'].append(f"Supervised: {sup_type} ({sup_conf:.0%})")

        # Priority 4: Baseline-only anomaly — DEMOTED to informational.
        # Baseline alone produces too many false positives on real-world
        # traffic because it was trained on lab data. We log it but do NOT
        # flag as attack unless rule-based also triggers.
        elif base_anomaly and rule_attack:
            result['is_attack'] = True
            result['attack_type'] = rule_type
            result['confidence'] = min(0.65, rule_conf * 0.7 + base_score * 0.1)
            result['is_anomaly'] = True
            result['anomaly_score'] = base_score
            result['detection_source'] = 'baseline+rules'
            result['reasons'].append(f"Baseline anomaly (score: {base_score:.2f})")
            result['reasons'].append(f"Rule-based: {rule_type} ({rule_conf:.0%})")

        # Priority 5: Lower-confidence rule-based only — still flag but at
        # reduced confidence.
        elif rule_attack and rule_conf >= 0.5:
            result['is_attack'] = True
            result['attack_type'] = rule_type
            result['confidence'] = rule_conf * 0.8
            result['detection_source'] = 'rules'
            result['reasons'].append(f"Rule-based: {rule_type} ({rule_conf:.0%})")

        # Update stats
        if result['is_attack']:
            with self._lock:
                self.stats['attacks_detected'] += 1
        if result.get('is_anomaly'):
            with self._lock:
                self.stats['anomalies_detected'] += 1

        return result

    def add_baseline_sample(self, features_dict):
        """Add a normal traffic sample for baseline learning (maps to UNSW format)."""
        if not self.baseline_learning:
            return
        try:
            from passive_monitoring.attack_dataset import map_live_features_to_unsw
            unsw_vec = map_live_features_to_unsw(features_dict)
            self.baseline_training_data.append(unsw_vec.tolist())
        except Exception:
            pass
        if len(self.baseline_training_data) >= self.baseline_min_samples:
            self._train_baseline()

    def _train_baseline(self):
        """Train the Isolation Forest baseline model."""
        try:
            from sklearn.ensemble import IsolationForest
            import joblib

            logger.info(f"Training baseline model with {len(self.baseline_training_data)} samples...")

            X = np.array(self.baseline_training_data)

            # Fit scaler if not already available
            if self.scaler is None:
                from sklearn.preprocessing import StandardScaler
                self.scaler = StandardScaler()
                X_scaled = self.scaler.fit_transform(X)
                joblib.dump(self.scaler, SCALER_PATH)
            else:
                X_scaled = self.scaler.transform(X)

            self.baseline_model = IsolationForest(
                n_estimators=100,
                contamination=0.05,
                random_state=42,
                n_jobs=-1,
            )
            self.baseline_model.fit(X_scaled)

            joblib.dump(self.baseline_model, BASELINE_MODEL_PATH)
            self.is_baseline_ready = True
            self.baseline_learning = False

            logger.info("Baseline model trained and saved successfully")

        except ImportError:
            logger.error("scikit-learn not installed – cannot train baseline model")
        except Exception as e:
            logger.error(f"Baseline training error: {e}")

    def train_supervised(self, csv_path, label_column='label', feature_columns=None):
        """
        Train supervised model from a labeled CSV dataset (e.g., Bot-IoT).

        Args:
            csv_path: Path to CSV dataset
            label_column: Name of the label/target column
            feature_columns: List of feature column names (None = auto-detect)
        """
        try:
            import pandas as pd
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.model_selection import train_test_split
            from sklearn.preprocessing import StandardScaler, LabelEncoder
            from sklearn.metrics import classification_report
            import joblib

            logger.info(f"Loading dataset from {csv_path}...")
            df = pd.read_csv(csv_path)
            logger.info(f"Dataset shape: {df.shape}")

            # Determine feature columns
            if feature_columns is None:
                from .feature_extractor import FEATURE_NAMES
                feature_columns = [c for c in FEATURE_NAMES if c in df.columns]
                if not feature_columns:
                    feature_columns = [c for c in df.columns if c != label_column]

            X = df[feature_columns].fillna(0).values
            y = df[label_column].values

            # Encode labels
            le = LabelEncoder()
            y_encoded = le.fit_transform(y)

            # Split
            X_train, X_test, y_train, y_test = train_test_split(
                X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
            )

            # Scale
            scaler = StandardScaler()
            X_train_scaled = scaler.fit_transform(X_train)
            X_test_scaled = scaler.transform(X_test)

            # Train
            logger.info("Training Random Forest classifier...")
            model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                random_state=42,
                n_jobs=-1,
                class_weight='balanced',
            )
            model.fit(X_train_scaled, y_train)

            # Evaluate
            y_pred = model.predict(X_test_scaled)
            report = classification_report(y_test, y_pred, target_names=le.classes_)
            logger.info(f"Classification Report:\n{report}")

            accuracy = model.score(X_test_scaled, y_test)
            logger.info(f"Accuracy: {accuracy:.4f}")

            # Save
            joblib.dump(model, SUPERVISED_MODEL_PATH)
            joblib.dump(scaler, SCALER_PATH)
            joblib.dump(le, LABEL_ENCODER_PATH)

            self.supervised_model = model
            self.scaler = scaler
            self.label_encoder = le
            self.is_supervised_ready = True

            logger.info("Supervised model trained and saved!")
            return {'accuracy': accuracy, 'report': report}

        except ImportError as e:
            logger.error(f"Missing dependency for training: {e}")
            return None
        except Exception as e:
            logger.error(f"Training error: {e}")
            return None

    def start_baseline_learning(self, min_samples=100):
        """Start collecting baseline samples for anomaly detection training."""
        self.baseline_learning = True
        self.baseline_min_samples = min_samples
        self.baseline_training_data = []
        logger.info(f"Baseline learning started (need {min_samples} samples)")

    def get_stats(self):
        with self._lock:
            stats = dict(self.stats)
        stats['supervised_ready'] = self.is_supervised_ready
        stats['baseline_ready'] = self.is_baseline_ready
        stats['baseline_learning'] = self.baseline_learning
        stats['baseline_samples'] = len(self.baseline_training_data)
        stats['baseline_min_samples'] = self.baseline_min_samples
        return stats
