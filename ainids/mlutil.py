"""Small helpers that must live in an importable module (joblib saves functions by name)."""
import numpy as np


def log1p_clip(X):
    """Compress huge ranges (bytes/s can be millions, ports are < 65536) before Isolation Forest."""
    return np.log1p(np.clip(np.asarray(X, dtype=float), 0, None))
