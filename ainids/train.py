"""Train and evaluate the two models.

Random Forest      (supervised)   learns from labelled examples: BENIGN vs PortScan, SYNFlood, ...
Isolation Forest   (unsupervised) learns only what BENIGN looks like and flags flows that are
                                  "easy to isolate" (unusual). It can notice attack types it
                                  has never seen, at the price of more false alarms.

Metrics are computed on a held-out TEST set that the models never saw during training.
"binary" metrics treat every non-BENIGN label as one class, "attack".
"""
import json
import time

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer

from .config import BENIGN, FEATURES, MODEL_DIR
from .mlutil import log1p_clip


def binary_metrics(y_true_attack, y_pred_attack):
    """Accuracy, precision, recall, F1, false positive rate and the confusion matrix."""
    tn, fp, fn, tp = confusion_matrix(y_true_attack, y_pred_attack, labels=[0, 1]).ravel()
    tn, fp, fn, tp = int(tn), int(fp), int(fn), int(tp)
    total = tn + fp + fn + tp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def split_cicids(df, holdout=None, seed=42):
    """Random stratified 70/30 split, or hold out whole files (e.g. 'Friday') as the test set."""
    if holdout:
        mask = df["__file"].str.contains(holdout, case=False)
        if mask.sum() == 0 or (~mask).sum() == 0:
            raise ValueError("holdout '%s' matches no file / all files" % holdout)
        return df[~mask].drop(columns="__file"), df[mask].drop(columns="__file")
    df = df.drop(columns="__file", errors="ignore")
    counts = df["Label"].value_counts()
    df = df[df["Label"].isin(counts[counts >= 2].index)]  # stratify needs >= 2 per class
    return train_test_split(df, test_size=0.3, stratify=df["Label"], random_state=seed)


def train_models(train_df, test_df, data_source, target_fpr=0.05, n_estimators=150, log=print):
    t0 = time.time()
    Xtr, ytr = train_df[FEATURES].to_numpy(), train_df["Label"].to_numpy()
    Xte, yte = test_df[FEATURES].to_numpy(), test_df["Label"].to_numpy()
    log("Train rows: %d | Test rows: %d" % (len(Xtr), len(Xte)))

    # ---- Random Forest -----------------------------------------------------------
    log("Training Random Forest (%d trees)..." % n_estimators)
    rf = RandomForestClassifier(n_estimators=n_estimators, min_samples_leaf=2, class_weight="balanced_subsample",
                                n_jobs=-1, random_state=42)
    rf.fit(Xtr, ytr)
    pred = rf.predict(Xte)
    rf_bin = binary_metrics((yte != BENIGN).astype(int), (pred != BENIGN).astype(int))
    rf_report = classification_report(yte, pred, output_dict=True, zero_division=0)

    # ---- Isolation Forest (trained on BENIGN only) ---------------------------------
    log("Training Isolation Forest on benign flows only...")
    Xb = Xtr[ytr == BENIGN]
    Xb_fit, Xb_val = train_test_split(Xb, test_size=0.2, random_state=42)
    iso = Pipeline([("log", FunctionTransformer(log1p_clip)),
                    ("iso", IsolationForest(n_estimators=200, random_state=42, n_jobs=-1))])
    iso.fit(Xb_fit)
    # Threshold: flag the lowest-scoring `target_fpr` fraction of *benign validation* flows.
    threshold = float(np.quantile(iso.decision_function(Xb_val), target_fpr))
    y_attack = (yte != BENIGN).astype(int)
    iso_scores = iso.decision_function(Xte)
    iso_bin = binary_metrics(y_attack, (iso_scores < threshold).astype(int))
    iso_bin["roc_auc"] = float(roc_auc_score(y_attack, -iso_scores)) if y_attack.min() != y_attack.max() else None
    rf_bin["roc_auc"] = float(roc_auc_score(y_attack, 1.0 - rf.predict_proba(Xte)[:, list(rf.classes_).index(BENIGN)])) \
        if y_attack.min() != y_attack.max() else None
    # The threshold is a trade-off: a stricter (lower) FPR budget catches fewer attacks.
    val_scores = iso.decision_function(Xb_val)
    tradeoff = []
    for f in (0.01, 0.02, 0.05, 0.10):
        thr = float(np.quantile(val_scores, f))
        m = binary_metrics(y_attack, (iso_scores < thr).astype(int))
        tradeoff.append({"target_fpr": f, "test_fpr": m["false_positive_rate"], "recall": m["recall"],
                         "precision": m["precision"]})

    importances = sorted(zip(FEATURES, rf.feature_importances_), key=lambda t: -t[1])[:10]
    meta = {
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "data_source": data_source,
        "features": FEATURES,
        "classes": [str(c) for c in rf.classes_],
        "if_threshold": threshold,
        "target_fpr": target_fpr,
        "n_train": int(len(Xtr)),
        "n_test": int(len(Xte)),
        "train_label_counts": {str(k): int(v) for k, v in zip(*np.unique(ytr, return_counts=True))},
        "test_label_counts": {str(k): int(v) for k, v in zip(*np.unique(yte, return_counts=True))},
        "if_tradeoff": tradeoff,
        "metrics": {"random_forest": rf_bin, "isolation_forest": iso_bin,
                    "random_forest_per_class": {k: v for k, v in rf_report.items()
                                                if k not in ("accuracy",)}},
        "feature_importance": [[n, float(v)] for n, v in importances],
        "train_seconds": round(time.time() - t0, 1),
    }
    joblib.dump(rf, MODEL_DIR / "rf.joblib", compress=3)
    joblib.dump(iso, MODEL_DIR / "iforest.joblib", compress=3)
    (MODEL_DIR / "meta.json").write_text(json.dumps(meta, indent=1))
    log("Saved models to %s" % MODEL_DIR)
    return meta
