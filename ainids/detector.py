"""Loads the trained models and gives a verdict for each finished flow."""
import json

import joblib
import numpy as np

from .config import BENIGN, FEATURES, MODEL_DIR


class Detector:
    """Verdict policy (simple and explainable):
         RF says attack with probability >= rf_threshold   -> "attack"   (severity from probability)
         else Isolation Forest says "unusual"              -> "anomaly"  (low severity, unknown type)
         else                                              -> "normal"
    """

    def __init__(self, rf_threshold=0.80):
        self.rf = joblib.load(MODEL_DIR / "rf.joblib")
        self.iso = joblib.load(MODEL_DIR / "iforest.joblib")
        self.meta = json.loads((MODEL_DIR / "meta.json").read_text())
        self.rf.n_jobs = 1  # tiny batches: threads would only add overhead
        self.rf_threshold = rf_threshold
        self.benign_idx = list(self.rf.classes_).index(BENIGN)
        self.threshold = self.meta["if_threshold"]

    @staticmethod
    def available():
        return all((MODEL_DIR / f).exists() for f in ("rf.joblib", "iforest.joblib", "meta.json"))

    @property
    def data_source(self):
        return self.meta.get("data_source", "unknown")

    def predict_batch(self, feature_dicts):
        X = np.array([[d[name] for name in FEATURES] for d in feature_dicts], dtype=float)
        proba = self.rf.predict_proba(X)
        iso_score = self.iso.decision_function(X)
        results = []
        for p, s in zip(proba, iso_score):
            best = int(np.argmax(p))
            label = str(self.rf.classes_[best])
            attack_prob = float(1.0 - p[self.benign_idx])
            anomaly = bool(s < self.threshold)
            if label != BENIGN and attack_prob >= self.rf_threshold:
                verdict = "attack"
            elif anomaly:
                verdict = "anomaly"
            else:
                verdict = "normal"
            results.append({"rf_label": label, "rf_attack_prob": attack_prob, "if_score": float(s),
                            "if_anomaly": anomaly, "verdict": verdict})
        return results
